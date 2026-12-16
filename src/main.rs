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

use std::collections::{BTreeSet, HashMap};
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
use score::{Action, Judge, Mode, Verdict};
use win::{human_mbps, human_mbps_opt, human_rate, human_rate_opt, pad};

#[derive(Parser)]
#[command(
    name = "pcdn-guard",
    version,
    about = "Detect and stop PCDN clients from eating your upload"
)]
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
    /// Soft-limit a process by its CPU instead of cutting its network (needs admin). Applying refuses
    /// system, conferencing and allow-listed names; --off releases any process.
    Throttle {
        #[arg(long)]
        pid: Option<u32>,
        #[arg(long)]
        name: Option<String>,
        /// Lift the limit again
        #[arg(long)]
        off: bool,
        /// With --off and an explicit --pid: clear a power-throttle request the ledger has no record of
        #[arg(long, requires_all = ["pid", "off"])]
        force_power: bool,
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
        /// Rehearse: automatic decisions are reported, not applied; manual block/release still act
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
        /// Rehearse: automatic decisions are reported, not applied; manual block/release still act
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
    /// Subscribe-style rule lists: fetch, inspect, or drop a cached one
    Feed {
        /// Fetch this one list instead of the ones the config declares
        #[arg(long)]
        url: Option<String>,
        /// Refuse to publish unless the body hashes to this SHA-256
        #[arg(long, requires = "url")]
        pin: Option<String>,
        /// Report what is cached, without touching the network
        #[arg(long)]
        show: bool,
        /// Machine-readable cache report
        #[arg(long)]
        json: bool,
        /// Drop a cached list (needs --url), or every cached list with --all
        #[arg(long)]
        forget: bool,
        /// All lists at once: the ones the config declares when fetching, the ones the cache holds
        /// when forgetting — which is how a list removed from the file still gets cleaned up
        #[arg(long)]
        all: bool,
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
        } => block_cmd(
            pid, name, image, ip, domain, no_hosts, port, proto, udp, rules,
        ),
        Cmd::Throttle {
            pid,
            name,
            off,
            force_power,
        } => throttle_cmd(pid, name, off, force_power),
        Cmd::UnblockAll => unblock_all_cmd(),
        Cmd::Unblock {
            image,
            name,
            domain,
            ip,
            port,
        } => unblock_cmd(image, name, domain, ip, port),
        Cmd::Guard {
            config,
            mode,
            interval,
            windows,
            dry_run,
        } => guard_cmd(config, mode, interval, windows, dry_run, lang),
        Cmd::Gui {
            config,
            mode,
            interval,
            dry_run,
        } => gui::run(load_config(config, mode, interval, lang)?, dry_run),
        Cmd::Config { init, path } => config_cmd(init, path),
        Cmd::Feed {
            url,
            pin,
            show,
            json,
            forget,
            all,
        } => feed_cmd(url, pin, show, json, forget, all),
        Cmd::Status { rules, json } => status_cmd(rules, json),
        Cmd::Probe { seconds, dump } => probe_cmd(seconds, dump),
    }
}

fn nic_cmd(seconds: f64) -> anyhow::Result<()> {
    // The window is both the sleep length and the rate denominator: a negative or NaN value panics
    // in the first and turns the second into a meaningless number.
    let seconds = config::checked_interval(seconds)?;
    let a = nic::snapshot()?;
    std::thread::sleep(std::time::Duration::from_secs_f64(seconds));
    let b = nic::snapshot()?;
    let primary = nic::primary_uplink(&b);

    println!(
        "{:<34} {:>5} {:>11} {:>11} {:>9} {:>5} mark",
        "interface", "type", "down", "up", "rate", "flags"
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
        let mark = if primary == Some(x.index) {
            "*UPLINK"
        } else {
            ""
        };
        // hw = a real adapter, fl = a filter driver's binding that mirrors its parent's
        // counters, tn = tunnel, lo = loopback.
        let flags = format!(
            "{}{}{}{}",
            if x.is_hardware() { "hw" } else { "--" },
            if x.is_filter_binding() { "fl" } else { ".." },
            if x.is_tunnel() { "tn" } else { ".." },
            if x.is_loopback() { "lo" } else { ".." },
        );
        println!(
            "{:<34} {:>5} {:>11} {:>11} {:>9} {:>5} {}",
            pad(&format!("{} {}", x.index, win::trunc(&x.alias, 32)), 40),
            x.if_type,
            human_rate(di as f64 / seconds),
            human_rate(doi as f64 / seconds),
            human_mbps(doi as f64 / seconds),
            flags,
            mark
        );
    }
    if let Some(i) = primary {
        if let Some(x) = b.iter().find(|x| x.index == i) {
            println!("uplink: {} \"{}\" — {}", x.index, x.alias, x.description);
        }
    }
    let routes = nic::default_route_indexes();
    println!(
        "default route interfaces: {}",
        if routes.is_empty() {
            "none".to_string()
        } else {
            routes
                .iter()
                .map(|i| {
                    b.iter()
                        .find(|x| x.index == *i)
                        .map(|x| format!("{i} {}", x.alias))
                        .unwrap_or_else(|| i.to_string())
                })
                .collect::<Vec<_>>()
                .join(", ")
        }
    );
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
        "{:>7}  {:<24} {:>5} {:>5} {:>6}  peers",
        "pid", "process", "tcp", "est", "udp"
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

/// The table `status` counts against, and the sentence it owes when that table could not be built.
///
/// [`registry`] answers for the commands that act, where the operator names the file on the command line.
/// `status` reports a run it is not part of, and the run has its own source:
/// [`crate::guard::Engine::start`] lays `cfg.rules` over the built-ins and only then adds the subscribed rows.
/// Built the flag's way, `status` asked [`Registry::admits`] about the wrong table — a feed row whose id one of
/// the local file's rules already holds was counted as loaded, and the per-list line called that list in effect
/// while the engine dropped the row and cut nothing for it. So the precedence here is the engine's: an explicit
/// `--rules` overrides, otherwise the configured file, otherwise the built-in table.
///
/// `cfg_said` is why a config could not be read, and it only speaks where no table was named: an unreadable
/// config means the configured rules file is unknown, which is a table this run could not have built either.
/// A machine with no config file has not lost anything, and a `--rules` the operator typed is a table whether
/// or not the config parses.
///
/// A file that cannot be read ends the engine rather than quietly narrowing it, so the built-in table this
/// returns for those cases is not the table a run uses, and counts taken from it are said as such.
fn status_registry(
    flag: Option<PathBuf>,
    cfg: Option<&Config>,
    cfg_said: Option<&str>,
) -> (std::sync::Arc<Registry>, Option<String>) {
    let named = flag
        .clone()
        .or_else(|| cfg.and_then(|c| c.rules.as_ref().map(PathBuf::from)));
    let Some(p) = named else {
        return (
            std::sync::Arc::new(Registry::builtin()),
            cfg_said.map(built_in_counts_note),
        );
    };
    match Registry::builtin().with_file(&p) {
        Ok(r) => (std::sync::Arc::new(r), None),
        Err(e) => (
            std::sync::Arc::new(Registry::builtin()),
            Some(built_in_counts_note(&t!(
                "规则文件 {p:?} 不可用（{e}）",
                "the rules file {p:?} is not usable ({e})"
            ))),
        ),
    }
}

/// The half every unusable-table reason shares: what the counts below therefore are.
fn built_in_counts_note(why: &str) -> String {
    t!(
        "{why}：下面的计数来自内置规则表，那不是本次运行用的表",
        "{why}; the counts below come from the built-in table, which is not the table this run would use"
    )
}

/// A residual rate for an operator's line, or the phrase that says there was no rate to read.
///
/// Zero is a measurement: a window whose adapters all answered and moved nothing unexplained really
/// did have nothing left over. A window that could not subtract its secondary adapters has an unknown
/// remainder, and printing `0 B/s` for it is the one report an operator reads as a clean bill of
/// health — the number is the least informative thing this field can be asked for.
fn human_residual(unattributed: Option<f64>) -> String {
    human_rate_opt(unattributed)
}

fn top_cmd(
    interval: f64,
    windows: u32,
    min_kbps: f64,
    mode: Mode,
    rules: Option<PathBuf>,
) -> anyhow::Result<()> {
    // Before `Sampler::start`, which opens a kernel session: the interval goes straight to
    // `Duration::from_secs_f64`, and a negative or NaN one panics with a live session behind it.
    let interval = config::checked_interval(interval)?;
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
        let residual = human_residual(snap.unattributed_up);
        println!(
            "\n[{}] uplink {} · up {} ({}) · down {} · tcp-attributed {} · unattributed {}",
            n,
            snap.uplink,
            human_rate_opt(snap.nic_up_rate()),
            human_mbps_opt(snap.nic_up_rate()),
            human_rate(snap.nic_down),
            human_rate(snap.tcp_up_total),
            residual,
        );
        println!(
            "{} {:<22} {:>10} {:>10} {:>7} {:>6} {:>6} {:>6} {:>6} {:<8} {:<8} rule",
            pad("pid", 7),
            "process",
            "up",
            "down",
            "tcp-up",
            "udp~",
            "udp-ep",
            "churn",
            "score",
            "level",
            "action"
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
                p.udp_fanout,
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

/// Whether a running process answers `--name <want>`.
///
/// One rule for every command that takes `--name`. `block` used to accept an arbitrary substring
/// while `unblock` and `throttle` accepted only the exact spelling, so `block --name node` cut
/// `node.exe` and the undo that followed answered "no running process matches" with the filter
/// installed. The extension may be left off (`node` for `node.exe`); a fragment may not — `nod`
/// names whichever processes happen to contain it, which is how a governance tool ends up cutting an
/// editor's upload.
fn name_answers(proc_name: &str, want: &str) -> bool {
    proc_name.eq_ignore_ascii_case(want)
        || std::path::Path::new(proc_name)
            .file_stem()
            .is_some_and(|s| s.eq_ignore_ascii_case(want))
}

/// How well a sampled process answers `explain`'s target: 3 for its pid, 2 for its exact image
/// name, 1 for a substring, 0 for no match.
fn rank_target(p: &collect::sampler::ProcStat, target: &str) -> u8 {
    if p.pid.to_string() == target {
        3
    } else if p.name.eq_ignore_ascii_case(target) {
        2
    } else if p.name.to_lowercase().contains(&target.to_lowercase()) {
        1
    } else {
        0
    }
}

/// Whether a window's match displaces the verdict already held. A stronger name always does; an
/// equally strong one does too, because the later window is the fresher measurement; a weaker one
/// never does, or a substring collision would silence the exact process already explained.
fn keep_match(new: u8, held: Option<u8>) -> bool {
    held.is_none_or(|h| new >= h)
}

fn explain_cmd(
    target: &str,
    interval: f64,
    windows: u32,
    rules: Option<PathBuf>,
) -> anyhow::Result<()> {
    let interval = config::checked_interval(interval)?;
    let reg = registry(rules);
    let mut sampler = Sampler::start()?;
    let mut judge = Judge::new(reg.clone());
    let mut last: Option<(u8, u32, f64, String, Verdict)> = None;
    for _ in 0..windows.max(1) {
        let snap = sampler.sample(interval);
        let verdicts = judge.evaluate(&snap, Mode::Observe);
        // Ranked, not first-found: `find` walks the sampler's order, so `explain 3` could answer for
        // `python3` while the process actually numbered 3 sat further down the list.
        let hit = verdicts
            .into_iter()
            .filter(|(p, _)| rank_target(p, target) > 0)
            .min_by_key(|(p, _)| std::cmp::Reverse(rank_target(p, target)));
        let Some((p, v)) = hit else { continue };
        let rank = rank_target(p, target);
        if keep_match(rank, last.as_ref().map(|(r, ..)| *r)) {
            // The image travels with the verdict because the pid does not own it any more than the
            // bytes do: if the number is handed to a new process before the last window is read, a
            // second lookup here would print that stranger's path beside this evidence.
            last = Some((rank, p.pid, snap.secs, p.image.clone(), v));
        }
    }
    let Some((_, pid, secs, image, v)) = last else {
        println!("no traffic attributed to {target} in {windows} window(s)");
        return Ok(());
    };
    println!("pid {pid}  {image}");
    println!(
        "assessment: {} (score {}) → {}",
        v.level.as_str(),
        v.score,
        v.action.as_str()
    );
    println!("recommended tier: {}", v.tier);
    println!("evidence:");
    for e in &v.evidence {
        println!("  {e}");
    }
    println!("(rates averaged over {secs:.1}s)");
    Ok(())
}

/// `block`'s argument list, one parameter per CLI flag. Clap hands them over flat, and grouping them
/// into a struct would move every flag away from the subcommand definition that names it.
#[allow(clippy::too_many_arguments)]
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
        let img = check_blockable(&img.to_string_lossy())?;
        let n = if udp {
            guard.block_udp(&img)?
        } else {
            guard.block_app(&img)?
        };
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
            for info in snaps.values().filter(|i| name_answers(&i.name, &n)) {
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
        let image = match check_blockable(&image) {
            Ok(t) => t,
            Err(e) => {
                eprintln!("[block] {e}");
                continue;
            }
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
    }
    if total == 0 {
        anyhow::bail!("nothing blocked");
    }
    println!("filters are persistent: they survive reboot. Undo with `pcdn-guard unblock-all`.");
    Ok(())
}

/// The config `block` has to honour, or the reason it cannot be known. Defaults stand for a machine
/// that has no config file; a file that exists but will not load says nothing about which processes
/// the operator exempted, and falling back to defaults there would install persistent filters
/// against a name the file may well have put on the allow list.
///
/// `exists()` is not the question to ask: it answers `false` for a refusal as well as for an absent
/// file, and a directory Windows would not let us stat is exactly the case where the defaults might
/// contradict the exemptions on disk.
fn blockable_config(path: Option<PathBuf>) -> anyhow::Result<Config> {
    let Some(p) = path else {
        return Ok(Config::default());
    };
    match p.try_exists() {
        Ok(false) => Ok(Config::default()),
        Ok(true) => Config::load(&p),
        Err(e) => {
            let path = p.display().to_string();
            Err(anyhow::anyhow!(t!(
                "无法确认配置 {path} 是否存在：{e}；读不到豁免名单时 `block` 不会安装持久过滤器",
                "cannot tell whether the config {path} exists: {e}; `block` will not install persistent filters while the exemptions it must honour cannot be read"
            )))
        }
    }
}

/// `block` points a gun at one process, and the automatic path refuses some targets. The manual
/// path asks the same policy: without it, `block --image C:\Windows\System32\csrss.exe`
/// would take the machine down along with whatever node client the operator meant.
///
/// The answer is the *folded* path, not a verdict, because the gate and the filter have to be keyed
/// on the same text: `wfp::ale_app_path` turns what it is handed into the NT device path a filter
/// matches byte for byte, so a `..` that the eligibility check folded away but the filter kept would
/// install a rule no process ever reports — `block` counts the filters it added and says success.
fn check_blockable(image: &str) -> anyhow::Result<String> {
    let cfg = blockable_config(Config::default_path())?;
    let image = config::resolved_image(image)?;
    let name = std::path::Path::new(&image)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    if cfg.may_act(&name, &image) {
        return Ok(image);
    }
    let why = cfg.leave_alone_reason(&name, &image).unwrap_or("protected");
    anyhow::bail!(
        "{image} is off limits ({why}); block is for node clients, not system or conferencing processes — use netsh or wf.msc if you really mean it"
    )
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
    let IpAddr::V4(v) = a else {
        return !a.is_loopback() && !a.is_unspecified();
    };
    let o = v.octets();
    let local = a.is_loopback() || a.is_unspecified();
    let pool = (o[0] == 198 && o[1] == 18)
        || (o[0] == 198 && o[1] == 19)
        || (o[0] == 100 && (o[1] & 0xc0) == 64);
    !local && !pool
}

/// Whether an endpoint filter's label names exactly this address. The current spelling brackets it
/// (`block remote [1.2.3.4]:5678 tcp`) and the legacy one ends with it, so a bare substring test
/// would report `1.2.3.44` under a query for `1.2.3.4` and miss every bracketed rule.
fn names_addr(name: &str, a: IpAddr) -> bool {
    let brack = format!("block remote [{a}]");
    if name.contains(&brack) {
        return true;
    }
    let bare = format!("block remote {a}");
    match name.find(&bare) {
        Some(i) => matches!(
            name[i + bare.len()..].chars().next(),
            None | Some(':') | Some(' ')
        ),
        None => false,
    }
}

/// One endpoint: hosts gets the durable cut, WFP gets the addresses already in use. The peers
/// of a live session hold established sockets, and ALE filters only speak at connect time, so
/// without the sinkhole the upload continues until the client redials.
/// The hosts file a `block`/`unblock` command has to touch. The guard can skip the sinkhole when it
/// cannot find the file; a CLI edit has nowhere else to go, and writing to an empty path would
/// report success against a file that does not exist.
fn hosts_path() -> anyhow::Result<PathBuf> {
    hosts::path().ok_or_else(|| anyhow::anyhow!("cannot locate the hosts file (no SystemRoot)"))
}

fn block_domain(
    d: &str,
    no_hosts: bool,
    port: Option<u16>,
    proto: Option<u8>,
) -> anyhow::Result<()> {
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
    // Resolved first, on purpose: once hosts answers this name with 127.0.0.1 the real addresses
    // are gone from every later lookup, so the pin has to be taken from the answer that still
    // means the CDN. A failure here is not fatal — the sinkhole is the durable half.
    let addrs = match resolve(&write) {
        Ok(a) => a,
        Err(e) if no_hosts => return Err(anyhow::anyhow!("{write}: {e}")),
        Err(e) => {
            out.push(format!(
                "dns: {e} — hosts carries the block, no live address pinned"
            ));
            Vec::new()
        }
    };
    let real: Vec<IpAddr> = addrs.iter().copied().filter(|a| pinnable(*a)).collect();
    let file = hosts_path()?;
    let mut hosts_refused = false;
    if !no_hosts {
        let r = hosts::apply(&file, std::slice::from_ref(&write))?;
        hosts_refused = r
            .refused
            .iter()
            .any(|x| x == &write || x.starts_with(&format!("{write} ")));
        if let Some(w) = &suffix {
            // The apex line is a claim about the file, so it waits for the report that says the entry went
            // in — added now or already there — rather than repeating the intention the operator stated.
            if !hosts_refused {
                out.push(format!(
                    "hosts: {w} is a suffix, which hosts cannot express — sinkholed the apex {write} instead"
                ));
            }
        }
        for x in &r.released {
            let why = x.clone();
            out.push(t!(
                "hosts：{why} 是受保护的分发域名，早前写入的条目已撤下",
                "hosts: took {why} out of the region — this build protects that name"
            ));
        }
        match (r.added.first(), hosts_refused) {
            (Some(_), _) => out.push(format!(
                "hosts: {write} -> {} in {}",
                hosts::SINK4,
                file.display()
            )),
            // The refusal below says what happened. "Already sinkholed" here would describe an entry
            // this build refuses to write, and the operator would go and look for a block that is not
            // in the file.
            (None, true) => {}
            (None, false) => out.push(format!(
                "hosts: {write} already sinkholed in {}",
                file.display()
            )),
        }
        if let Some(b) = &r.backup {
            out.push(format!("hosts: original kept at {}", b.display()));
        }
        for x in &r.refused {
            // A refusal is the receipt for the one thing this call did not do, and it is printed whether or
            // not the name came from widening a suffix: a run that pinned addresses and quietly dropped the
            // name the operator typed is the run they have to be able to see.
            out.push(format!("hosts: refused {x}"));
        }
    } else {
        out.push("hosts: skipped (--no-hosts), so this expires with the DNS answer".into());
    }
    let d = write;
    let mut pinned: Vec<guard::Pin> = Vec::new();
    let mut filters = 0usize;
    match enforce::wfp::Guard::open() {
        Err(e) => out.push(format!("wfp: no live-address pin ({e})")),
        Ok(g) => {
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
                let landed: Vec<usize> = real
                    .iter()
                    .map(|a| guard_filter(&g, *a, port, proto))
                    .collect();
                filters = landed.iter().sum();
                pinned = recorded_pins(&d, &real, &landed, port, proto);
                let (ok_n, real_n) = (pinned.len(), real.len());
                out.push(t!(
                    "wfp：已固定 {ok_n}/{real_n} 个地址，共 {filters} 条过滤器",
                    "wfp: pinned {ok_n}/{real_n} live address(es), {filters} filter(s)"
                ));
            }
        }
    }
    if pinned.is_empty() && (no_hosts || hosts_refused) {
        // Both halves below are a nonzero exit, and the lines above may describe a change that already
        // happened: a protected entry taken out of hosts is a file the operator has to know was edited.
        // Printing the report first keeps the failure the failure and loses the receipt.
        println!("{}", out.join("\n"));
        if no_hosts {
            // With hosts skipped, the pin *is* the block. Reporting success having installed nothing
            // would leave the operator defending a peer that was never touched.
            anyhow::bail!("{d}: no WFP filter was installed, so nothing was blocked");
        }
        // The other half of the same promise: hosts was not allowed to take the name, so a quiet
        // success here reports a block that exists in neither layer.
        anyhow::bail!(t!(
            "{d}：hosts 拒绝写入这个域名，也没有装上 WFP 过滤器，等于没有阻断",
            "{d}: hosts refused this name and no WFP filter went in, so nothing was blocked"
        ));
    }
    // A ledger that refuses the pins hides them from `unblock --domain`, which finds filters only
    // through the record. The hosts half really did land and is undone by that same command, so the
    // two are reported apart: the filter list names the addresses the operator has to lift by hand.
    let unrecorded = match guard::record_block(&d, &pinned) {
        Err(e) if !pinned.is_empty() => Some(e.to_string()),
        Err(e) => {
            out.push(format!("state: {e}"));
            None
        }
        Ok(()) => None,
    };
    println!("{}", out.join("\n"));
    if let Some(e) = unrecorded {
        let by_ip = pinned
            .iter()
            .map(|p| p.ip.clone())
            .collect::<Vec<_>>()
            .join(", ");
        return Err(anyhow::anyhow!(t!(
            "{e} — 已为 {d} 安装 {filters} 条过滤器但未写入记录（{by_ip}），请用 `pcdn-guard unblock --ip <地址>` 逐条解除，或 `unblock-all`",
            "{e} — {filters} filter(s) installed for {d} are not recorded ({by_ip}); lift them with `pcdn-guard unblock --ip <address>` per address, or `unblock-all`"
        )));
    }
    println!("undo with `pcdn-guard unblock --domain {d}` or `unblock-all`");
    Ok(())
}

/// Pins worth recording: one per address the engine actually placed a filter for. An address it
/// rejected has nothing to lift, and recording it would promise `unblock --domain` coverage for a
/// rule that was never written.
fn recorded_pins(
    domain: &str,
    addrs: &[IpAddr],
    landed: &[usize],
    port: Option<u16>,
    proto: Option<u8>,
) -> Vec<guard::Pin> {
    addrs
        .iter()
        .zip(landed)
        .filter(|(_, n)| **n > 0)
        .map(|(a, _)| guard::Pin {
            domain: domain.to_string(),
            ip: a.to_string(),
            port,
            proto,
            // Stamped by `record_block`, which is what knows the installation it just wrote.
            claim: 0,
        })
        .collect()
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

/// Which policy floor, if any, a manual `throttle` target stands under, and the name it judged.
///
/// The same question `block --image` asks before it writes a filter (`check_blockable`), answered the
/// same way: the automatic path will not idle `csrss.exe` or a meeting client, and a command an
/// operator types by hand has to be held to the list too, because `--name` fans out to every process
/// that answers to it. Read off the snapshot when the process is in it and off the image path when it
/// is not — the number can be one the walk missed, and the floor is keyed on name *and* directory.
///
/// `born` is the creation stamp of the process the write is aimed at, and it decides which record the
/// name comes from. A snapshot entry that disagrees with it is the record of a process that has since
/// exited, and answering off that row would either clear a stranger now standing on the number or idle
/// the very name the list exists to keep running — so a disagreement falls back to the live read. The
/// name comes back with the reason so a refusal cannot cite one process under another's name.
///
/// A stamped instance whose image cannot be read is refused outright: the basename may be off every
/// list, and the floors that are keyed on the *directory* cannot be cleared by a path this run never got.
fn throttle_floor(
    cfg: &Config,
    table: &HashMap<u32, procs::ProcInfo>,
    pid: u32,
    born: u64,
) -> Option<(&'static str, String)> {
    let stale = table
        .get(&pid)
        .is_some_and(|i| born != 0 && i.created != 0 && i.created != born);
    let (name, image) = match table.get(&pid) {
        Some(i) if !stale => (i.name.clone(), i.image.clone()),
        _ => {
            let image = procs::image_path(pid).unwrap_or_default();
            match std::path::Path::new(&image).file_name() {
                Some(n) => (n.to_string_lossy().into_owned(), image),
                // A path the OS will not name is not evidence that the process is unprotected, and
                // `<pid N>` cannot match a path rule. Where the table still attests to this number,
                // judge by what it recorded: guessing the other way would idle a conferencing helper
                // whose image query fails, and the row can only ever make the write more cautious.
                None => match table.get(&pid) {
                    Some(i) => (i.name.clone(), i.image.clone()),
                    None => (format!("<pid {pid}>"), image),
                },
            }
        }
    };
    // ... but a recorded name is not a recorded path. The directory floors — a helper under `\zoom\`,
    // anything under `%WINDIR%` — are matched against the image, and an empty one answers every rule
    // with "not under it". A number this run can stamp but not name is a live process it is being asked
    // to idle without knowing where it lives, so the floor refuses it. An unstamped one (`born == 0`)
    // never reaches the write, whose own refusal names the reason.
    if image.trim().is_empty() && born != 0 {
        return Some(("image path unreadable", name));
    }
    cfg.leave_alone_reason(&name, &image).map(|why| (why, name))
}

/// Whether the process standing on a name-selected number is still the one the name matched.
///
/// `--name` selects processes, not numbers: a client that exits and hands its pid to a helper would
/// otherwise take the idle class the operator asked for against the client, under a name it never
/// answered to. The promise is the instance the number carried when the name was expanded, so a
/// selection that could not be stamped cannot vouch for a later reading either — `born == 0` answers
/// `false`, and the operator names the process by number once the table can read it. A number that
/// cannot be stamped *now* answers `true`, because the write refuses an unstamped instance on its own
/// grounds, which names the real reason instead of guessing here about which process the operator meant.
fn name_instance_stands(born: u64, live: u64) -> bool {
    born != 0 && (live == 0 || born == live)
}

fn throttle_cmd(
    pid: Option<u32>,
    name: Option<String>,
    off: bool,
    force_power: bool,
) -> anyhow::Result<()> {
    let table = procs::snapshot();
    let mut pids: Vec<u32> = Vec::new();
    // Which instance each name-selected number stood for when the name was expanded, and the name that
    // selected it. `--name` is a promise about a process, not about the number it happens to hold: a
    // client that exits and hands its pid to a helper would otherwise take the idle class the operator
    // asked for against the client. An explicit `--pid` makes no such promise, so it stays a bare number
    // and is anchored only by the stamp the ledger writes with it.
    let mut named: HashMap<u32, (u64, String)> = HashMap::new();
    if let Some(p) = pid {
        pids.push(p);
    }
    if let Some(n) = name {
        for info in table.values().filter(|i| name_answers(&i.name, &n)) {
            pids.push(info.pid);
            named.insert(info.pid, (info.created, n.clone()));
        }
    }
    if pids.is_empty() {
        anyhow::bail!("throttle needs --pid or a running --name");
    }
    pids.sort_unstable();
    pids.dedup();
    // Only the direction that *applies* answers to the policy floors, and it reads them from the same
    // file the guard uses: `--name svchost` is a fan-out over every service host on the machine, and
    // a command written to quiet one node client would idle all of them. A release is never held to
    // it — lifting a limit off a protected process is the safe way to be wrong.
    let cfg = (!off)
        .then(|| blockable_config(Config::default_path()))
        .transpose()?;
    let (recorded, _) = guard::load_state();
    let mut done: Vec<enforce::throttle::Target> = Vec::new();
    let mut ok = 0usize;
    // What the per-pid sequence in `guard::soften` left behind: `restored` counts the pids whose class
    // came back because its row could not be finalised, `owed` the ones still at IDLE with an
    // unfinished row, and `record_err` keeps the sentences the exit error is built from. The third
    // field of an owed row says whether the ledger holds *no* record of the throttle at all, which is
    // the difference between a retry that refreshes a row and one that has to append it.
    let mut restored = 0usize;
    let mut owed: Vec<(enforce::throttle::Target, String, bool)> = Vec::new();
    let mut record_err: Option<String> = None;
    // Every refusal, kept rather than only printed: a command that touched none of the pids it was
    // given has not produced the state the operator asked for, and a script reading the exit code
    // cannot see that in a line already scrolled past.
    let mut errs: Vec<String> = Vec::new();
    for p in &pids {
        if off {
            // A release is written against the record, not against a fresh read of the process: the
            // class the pid had *before* we touched it exists nowhere else. `release_all` is the
            // same sweep `unblock-all` runs, so a number whose process exited — or that changed
            // hands — retires its row here instead of rewriting the stranger's priority, and a
            // protected process that will not answer stays throttled with its record intact.
            //
            // Every row for the number, not the first one: the ledger keeps a record per throttled
            // instance, so a pid that was reused holds one row for the process that exited and one
            // for the process standing on the number now. Releasing only the first reported
            // "released 1/1" and exited clean while the live process stayed at IDLE.
            let (rows, recorded_row) = release_rows(&recorded, *p, procs::created(*p));
            let (mut rel, ledger) = guard::release_retire(&rows);
            let mut write_err = ledger.err();
            let sweep_finished_rows = !rel.done.is_empty();
            if !rel.clean() {
                // The one release a ledger needs no part in. The sweep above refuses a record with
                // no saved class — correctly, since restoring means naming the class to restore — and
                // that leaves an operator with a pid whose priority is already its own and whose only
                // remaining state is the power-throttle request: the half a failed rollback reports
                // as "only the power throttle is still set". Clearing it needs no class at all, so a
                // row with nothing recorded behind it gets one more try before it is called failed,
                // and the refusal below is the refusal to clear the power state.
                // Every such row, and only rows this sweep actually refused: the ledger keeps one
                // record per instance, so a reused pid can hold a blind row next to a row whose
                // restore genuinely failed. Clearing the blind one has to retire its own record too
                // — printing "released" while the row stays on disk makes every later run repeat the
                // same half-finished release, and `unblock-all` count a debt that was paid.
                let blind: Vec<enforce::throttle::Target> = rel
                    .failed
                    .iter()
                    .filter(|(t, _)| t.priority == 0)
                    .map(|(t, _)| *t)
                    .collect();
                for t in blind {
                    // A matching creation stamp proves which process is standing on the number. It says
                    // nothing about who asked for its power policy, and a pid the ledger never named is
                    // exactly where that difference costs something: an application that throttles its
                    // own helper is somebody else's policy, and clearing it is a write this command
                    // cannot claim to be undoing. Only an operator who has decided otherwise overrides
                    // that, and the override reports the instance it was aimed at, so a pid that changed
                    // hands since the throttle is visible in the log rather than silently rewritten.
                    //
                    // The override is aimed at one number, so it is honoured for one number: `--name`
                    // fans out to every process that answers to it, and a flag set for the run would
                    // otherwise clear the power policy of helpers the operator never pointed at.
                    let aimed = force_power && pid == Some(t.pid);
                    if !recorded_row {
                        let (pid, ask) = (t.pid, t.pid);
                        if !aimed {
                            // Whether the override can reach this pid at all is a question about the
                            // process, not the row: a row that recorded no class describes a process
                            // found at IDLE, and `clear_power_only` refuses to clear a hint from one that
                            // is still there — it has no original class to fall back to. Naming the flag
                            // anyway sends the operator to a command whose only answer is that it wrote
                            // nothing.
                            let at = enforce::throttle::priority(pid);
                            let lever = if power_override_reaches(at) {
                                t!(
                                    "确认归属后用 `throttle --off --pid {ask} --force-power`",
                                    "after checking, run `throttle --off --pid {ask} --force-power`"
                                )
                            } else if at.is_some() {
                                t!(
                                    "它仍停在 IDLE，而 `throttle --off --pid {ask} --force-power` 会拒绝这样的进程：先把优先级手工设回它本来该有的值",
                                    "it is still at IDLE, which `throttle --off --pid {ask} --force-power` refuses, so give it back a real class by hand first"
                                )
                            } else {
                                t!(
                                    "它的优先级已读不到，先确认进程还在再决定用哪条命令",
                                    "its class no longer reads back, so check that the process is still there before choosing a command"
                                )
                            };
                            println!(
                                "  pid {pid}: {}{lever}",
                                t!(
                                    "账本里没有这个进程的记录，无法判断节能节流是不是本工具设的；未写入。",
                                    "no ledger row names this process, so nothing here can prove this tool set its power throttle; nothing was written. "
                                )
                            );
                            let why = t!(
                                "归属未确认，节能节流保持原样",
                                "ownership unconfirmed, the power request was left set"
                            );
                            for (_, failure) in rel.failed.iter_mut().filter(|(row, _)| *row == t) {
                                *failure = format!("{failure}; {why}");
                            }
                            continue;
                        }
                        let born = instance_age(t.created);
                        println!(
                            "  pid {pid}: {}",
                            t!(
                                "账本没有记录，按 --force-power 清除这个进程（已运行 {born}）的节能节流",
                                "no ledger row; clearing the power throttle of the process that has been running {born}"
                            )
                        );
                    }
                    match guard::clear_power_held(t) {
                        Ok(()) => {
                            let cur = enforce::throttle::priority(t.pid).unwrap_or(0);
                            println!(
                                "  pid {}: its class was already {} and no record was owed, cleared the power throttle",
                                t.pid,
                                pri_name(cur)
                            );
                            rel.done.push(t);
                            rel.failed.retain(|(f, _)| *f != t);
                            // This commit retired the fallback rows only. Any rows restored
                            // by the original sweep still need its failed retirement retried.
                            if rel.clean() && !sweep_finished_rows {
                                write_err = None;
                            }
                        }
                        Err(e) => {
                            for (_, why) in rel.failed.iter_mut().filter(|(row, _)| *row == t) {
                                *why = format!("{why}; clearing the power throttle: {e:#}");
                            }
                        }
                    }
                }
            }
            if let Some(e) = write_err {
                let detail = format!("pid {p}: {e:#}");
                if recorded_row {
                    record_err = Some(note_record_err(record_err, detail));
                } else if let Some((_, why)) = rel.failed.first_mut() {
                    // The sweep used a placeholder. A ledger error here does not mean an
                    // undo row remains for this PID.
                    *why = format!("{why}; {detail}");
                }
            }
            if rel.clean() {
                ok += 1;
            } else {
                for (row, e) in &rel.failed {
                    eprintln!("[throttle] pid {}: {e}", row.pid);
                    errs.push(format!("pid {}: {e}", row.pid));
                }
            }
            continue;
        }
        // Read the process before asking the policy anything: the floor and the write have to answer
        // for the same instance, and a pid whose number changed hands since the snapshot is the one
        // case where the table's name and the process on the handle disagree. `soften` re-reads the
        // class on its own handle, so this stamp is what the ledger records and nothing here trusts
        // the table for the write.
        let live = enforce::throttle::target(*p);
        // The name was expanded against the snapshot above; this is the process the write would reach.
        // When the two disagree the thing the operator named is gone, and the limit belongs to nothing:
        // a pid number is recycled, and idling whatever took it is a change nobody asked for. The next
        // expansion of the same name finds the live instance under its own number.
        if let Some((born, n)) = named.get(p) {
            if !name_instance_stands(*born, live.created) {
                let pid = *p;
                let why = if *born == 0 {
                    t!(
                        "展开 {n} 时读不到它的创建时间，无法确认 pid {pid} 还是同一个进程，未限流",
                        "the {n} this name matched could not be stamped when the name was expanded, so pid {pid} cannot be shown to be that process still; nothing was written"
                    )
                } else {
                    t!(
                        "展开 {n} 时的那个进程已经不在了，pid {pid} 现在是另一个进程，未限流",
                        "the {n} this name matched is gone and pid {pid} answers to a different process now, so nothing was written"
                    )
                };
                eprintln!("[throttle] {why}");
                errs.push(why);
                continue;
            }
        }
        // The policy floors answer for this direction only: a release is never held to them.
        if let Some(cfg) = cfg.as_ref() {
            if let Some((why, name)) = throttle_floor(cfg, &table, *p, live.created) {
                let pid = *p;
                eprintln!(
                    "[throttle] {}",
                    t!(
                        "pid {pid}（{name}）在保护名单里（{why}），未限流",
                        "pid {pid} ({name}) is off limits ({why}), nothing was written"
                    )
                );
                errs.push(format!(
                    "pid {pid}: {}",
                    t!(
                        "{name} 属于受保护进程（{why}）",
                        "{name} is protected ({why})"
                    )
                ));
                continue;
            }
        }
        // The returned record is what was actually applied — it knows whether the power throttle
        // landed, which is the second lever a release has to lift.
        //
        // One pid at a time, in the engine's order ([`guard::soften`]): journal, write, finalise. A
        // batch that applied every pid and recorded afterwards kept its undo only as long as the
        // process did — killed or interrupted halfway, the pids already at IDLE carried their original
        // class in this command's memory and nowhere else, and `throttle --off` refuses to restore a
        // class nothing recorded.
        match guard::soften(live) {
            guard::Soften::Applied(t) => {
                ok += 1;
                done.push(t);
            }
            guard::Soften::Unrecorded(e) => {
                let pid = *p;
                let why = t!(
                    "原始优先级未能记账，因此未改动它",
                    "its original class could not be recorded, so it was left alone"
                );
                eprintln!("[throttle] pid {pid}: {why}: {e}");
                errs.push(format!("pid {pid}: {why}: {e}"));
            }
            guard::Soften::Refused { write, undo } => {
                let pid = *p;
                let detail = match undo {
                    Some(re) => {
                        let why = t!(
                            "它的账本行也没能放回去",
                            "and its ledger row could not be put back"
                        );
                        format!("{write} ({why}: {re})")
                    }
                    None => write,
                };
                // Printed in full, not just the write: a row this run left on the ledger is the reason
                // the next `--off` may refuse, and an operator who only saw the first half has no idea
                // the file is holding a record nobody is throttling.
                eprintln!("[throttle] pid {pid}: {detail}");
                errs.push(format!("pid {pid}: {detail}"));
            }
            guard::Soften::Restored { write, undo } => {
                let pid = *p;
                let why = t!(
                    "撤销记录未能写入，已把优先级恢复",
                    "the undo record could not be written, so its priority was put back"
                );
                let detail = match undo {
                    Some(re) => {
                        let extra = t!(
                            "，且这条已用完的记录也没能从账本里清掉",
                            ", and its spent record could not be cleared from the ledger"
                        );
                        format!("{why}：{write}{extra} ({re})")
                    }
                    None => format!("{why}：{write}"),
                };
                eprintln!("[throttle] pid {pid}: {detail}");
                errs.push(format!("pid {pid}: {detail}"));
                restored += 1;
                record_err = Some(note_record_err(record_err, why));
            }
            // The write landed, then a release spent the record under it, so the pid is back at its own
            // class. Counting it as throttled would report an undo this run no longer owns.
            guard::Soften::Released(why) => {
                let pid = *p;
                // Two answers reach this arm, and the parenthetical says which: the row was spent after
                // the write, or it was gone before the write was attempted and no process was touched.
                // Either way the ledger checked the instance and found no restore owed, which is not the
                // same report as "your throttle is in force and recorded".
                let detail = t!(
                    "撤销记录已被别的释放用掉，账本核对后确认它已不再欠一次恢复",
                    "a release spent its undo record, and the ledger finds this instance owes no restore"
                );
                eprintln!("[throttle] pid {pid}: {detail} ({why})");
                errs.push(format!("pid {pid}: {detail}"));
            }
            guard::Soften::Stranded {
                settled,
                restore,
                recorded,
                ..
            } => {
                let pid = *p;
                // Two different sentences about the same stranded write. Where the ledger was read and
                // refused the new copy, its old row is known to stand and a release can be offered;
                // where it could not be read at all, nothing this call knows says the row is still
                // there, and an operator told to spend an undone record runs a release that finds
                // nothing.
                let why = if recorded {
                    t!(
                        "撤销记录未能写入，且优先级无法确认恢复",
                        "the undo record could not be written and its restoration could not be confirmed"
                    )
                } else {
                    t!(
                        "撤销记录未能写入，而账本读不出它是否还在",
                        "the undo record could not be written and the ledger cannot say whether it stands"
                    )
                };
                // `restore` describes the write that failed, not where the process ended: `set` also
                // refuses when the class came back and only the power hint would not clear. Say which
                // of the two the pid is in, from the process itself.
                let cur = enforce::throttle::priority(pid);
                let state = match cur {
                    Some(v) if v == settled.priority => {
                        let back = pri_name(v);
                        t!(
                            "优先级已回到 {back}，只剩节能节流未清除",
                            "its class is back at {back}, so only the power throttle is left"
                        )
                    }
                    Some(v) => {
                        let at = pri_name(v);
                        t!("优先级仍停在 {at}", "its class is still {at}")
                    }
                    None => t!("优先级已读不到", "its class no longer reads back"),
                };
                let tail = t!("（{state}）", " ({state})");
                eprintln!("[throttle] pid {pid}: {why} — {restore}{tail}");
                errs.push(format!("pid {pid}: {why} ({restore}; {state})"));
                // `settled` is the row to write back, which names the class the record saved rather than
                // the IDLE this call put on the process. Reading the other one back makes a process whose
                // class came back look throttled, and points `recovery_hint` at a class to restore that
                // the process is already free of.
                owed.push((settled, restore, false));
                record_err = Some(note_record_err(record_err, why));
            }
            // Nothing on disk names this throttle any more, and the ledger refused to take the record
            // back: no release can find the class, so it has to be printed for a hand restore. The pid
            // still joins the retry below — a row that lands between now and then turns this into an
            // ordinary `throttle --off`, and the per-pid note says which of the two it became.
            guard::Soften::Untracked { row, restore } => {
                let pid = *p;
                let why = t!(
                    "撤销记录已不在账本上，补记也未能写入",
                    "its record is off the ledger and the replacement could not be written"
                );
                let want = format!("{} (0x{:04x})", pri_name(row.priority), row.priority);
                // Which lever is actually unrecorded. A row saved against a process already at IDLE holds
                // the power hint and no class at all, and telling the operator to restore a class the
                // process is not missing leaves the hint running behind the sentence that says it was
                // handled.
                let detail = match enforce::throttle::priority(pid) {
                    Some(v) if v != enforce::throttle::IDLE_CLASS => {
                        let pri = pri_name(v);
                        t!(
                            "优先级已在 {pri}，只剩没记录的节能节流，用 `throttle --off --pid {pid} --force-power` 清除",
                            "its class is back at {pri}, so what is unrecorded is the power hint; clear it with `throttle --off --pid {pid} --force-power`"
                        )
                    }
                    Some(_) => t!(
                        "进程仍停在 IDLE，请手动恢复为 {want}",
                        "the process is still at IDLE; restore it by hand to {want}"
                    ),
                    None => t!(
                        "优先级已读不到，原值是 {want}，请先确认进程再手动恢复",
                        "its class no longer reads back and its original was {want}; look at the process before restoring it by hand"
                    ),
                };
                let tail = t!("；{detail}", "; {detail}");
                eprintln!("[throttle] pid {pid}: {why} — {restore}{tail}");
                errs.push(format!("pid {pid}: {why} ({restore}; {detail})"));
                owed.push((row, restore, true));
                record_err = Some(note_record_err(record_err, why));
            }
        }
    }
    // Where each unfinished pid's row stands once the retry has run, so the sentence below can tell the
    // operator which lever reaches it. Four answers, and only one of them is a free pass: `Recorded`
    // means the row is back and a later `--off` finishes it, `Absent` means the ledger read the file and
    // found no row for this claim, `Spent` means it read the *process* and found the limit already
    // lifted, and `Unreadable` means the file never opened, which proves nothing about either.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Row {
        Recorded,
        Absent,
        Spent,
        Unreadable,
    }
    let mut row_state: Vec<Row> = vec![Row::Unreadable; owed.len()];
    if !off {
        // Nothing is re-applied here: only the pids still sitting at IDLE with an unfinished row get
        // one more attempt at being recorded, because a recorded row is the difference between
        // `throttle --off` and the task manager. Two shapes of attempt, because two shapes of hole. A
        // row the ledger still holds is *refreshed*, and `finalise_throttled` deliberately cannot
        // append: writing back a claim a release already spent is how a freed throttle comes back from
        // the dead. A throttle whose row is off the ledger has nothing to refresh, so its retry is
        // `recover_throttled` — the write that adds a row and leaves a newer claim on it. Retrying that
        // pid with the update-only path is what left it reporting no row on disk forever.
        for (slot, (row, _, unrecorded)) in row_state.iter_mut().zip(owed.iter()) {
            let one = std::slice::from_ref(row);
            let again: anyhow::Result<Row> = if *unrecorded {
                // The refused append is its own answer: the ledger holds no row because it checked that
                // none is owed, which is not the same claim as a row it simply could not find.
                guard::recover_throttled(one).map(|mut rows| match rows.pop() {
                    Some(Some(_)) => Row::Recorded,
                    Some(None) => Row::Spent,
                    None => Row::Absent,
                })
            } else {
                guard::finalise_throttled(one).map(|rows| {
                    if rows.first().is_some_and(|r| r.is_some()) {
                        Row::Recorded
                    } else {
                        Row::Absent
                    }
                })
            };
            match again {
                // A row that answers for this instance is one a release can find again, which is all
                // the operator needs to finish it: whether this run wrote it or an older journal did is
                // not their question.
                Ok(r) => *slot = r,
                Err(re) => eprintln!("[state] {re}"),
            }
        }
    }
    println!(
        "{} {ok}/{} pid(s): {}",
        if off { "released" } else { "throttled" },
        pids.len(),
        pids.iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(",")
    );
    for p in &pids {
        match enforce::throttle::priority(*p) {
            Some(v) => println!("  pid {p}: priority is now {}", pri_name(v)),
            None => println!("  pid {p}: priority unreadable (gone or protected)"),
        }
    }
    let left = errs.len();
    let total = pids.len();
    let detail = errs.join("; ");
    if off {
        if left > 0 {
            let ledger = record_err.map_or_else(String::new, |e| {
                t!(
                    "；state.json 未能更新：{e}",
                    "; state.json could not be updated: {e}"
                )
            });
            return Err(anyhow::anyhow!(t!(
                "{left}/{total} 个 pid 未能恢复：{detail}{ledger}",
                "{left} of {total} pid(s) were not released: {detail}{ledger}"
            )));
        }
        // Every process came back and the ledger refused to say so. That is unfinished work, not a
        // note: the rows still stand, so the next `throttle --off` re-releases pids that are already
        // at their own class, and a caller that trusts the exit code cannot see the difference.
        if let Some(e) = record_err {
            return Err(anyhow::anyhow!(t!(
                "{e} — {ok}/{total} 个进程已恢复，但 state.json 没有写入：记录仍在账本上，重跑本命令或 `unblock-all` 会再试一次",
                "{e} — {ok} of {total} pid(s) came back but state.json was not written: their rows still stand, so re-running this command or `unblock-all` retries them"
            )));
        }
        return Ok(());
    }
    let Some(e) = record_err else {
        if left > 0 {
            return Err(anyhow::anyhow!(t!(
                "{left}/{total} 个 pid 未能限流：{detail}",
                "{left} of {total} pid(s) were not throttled: {detail}"
            )));
        }
        println!("priority drops to IDLE and the process stops claiming the machine; a bandwidth cap needs the tunnel shaper");
        return Ok(());
    };
    if owed.is_empty() {
        // Each pid is finalised on its own now, so a row that could not be written says nothing about
        // the ones that were: the sentence has to name what came back and what is still limited, or it
        // sends the operator to undo a throttle this run never left in place.
        let rolled = restored;
        let kept = if done.is_empty() {
            t!("，本次没有限流", "; nothing is throttled")
        } else {
            let n = done.len();
            t!(
                "；另有 {n} 个已限流且记录完整",
                "; {n} more are throttled with their row recorded"
            )
        };
        return Err(anyhow::anyhow!(t!(
            "{e} — 未能写入撤销记录，已将 {rolled} 个进程恢复为原来的优先级{kept}",
            "{e} — the undo record could not be written, so {rolled} pid(s) were restored to their original class{kept}"
        )));
    }
    let owed_n = owed.len();
    // Two different holes, and the operator's next move depends on which one a pid fell into. The
    // error from `set` describes the write it attempted, not the state the process is in: a rollback
    // that put the class back and could not clear the power hint leaves the pid running at its own
    // priority, and telling the operator to restore that class by hand sends them to the wrong lever
    // — or to the task manager for a process that is already fine. So read the class back.
    let now: Vec<Option<u32>> = owed
        .iter()
        .map(|(t, _, _)| enforce::throttle::priority(t.pid))
        .collect();
    let back: Vec<bool> = owed
        .iter()
        .zip(&now)
        .map(|((t, _, _), n)| *n == Some(t.priority))
        .collect();
    let detail = owed
        .iter()
        .zip(&back)
        .zip(&now)
        .zip(&row_state)
        .map(|((((t, r, _), back), now), row)| {
            // A refused append is a different reading of the process from the other three: the ledger
            // looked and found nothing to undo, so the sentence has to say which of the two answers it
            // got rather than repeat "still at IDLE" for a pid that is not under a limit, or worse, for
            // a number somebody else is standing on.
            let left = if *row == Row::Spent {
                if *back {
                    ts!("限速已解除", "the limit is already off")
                } else {
                    // The class read back *here* cannot say why the ledger owed nothing: the check that
                    // decided it ran inside the transaction, on the handle whose stamp proved the
                    // instance, and it answered with a bool. Naming one of its three reasons from a
                    // later reading invents an identity answer the second read never had.
                    ts!(
                        "账本复查后确认它已不再欠恢复（进程已退出、换了实例，或优先级本就回到了记录的原值）",
                        "the ledger rechecked the row and owes no restore (the process exited, changed hands, or its class was already the one recorded)"
                    )
                }
            } else if *back {
                ts!("仅剩节能节流未清除", "only the power throttle is still set")
            } else {
                ts!("优先级仍停在 IDLE", "the class is still IDLE")
            };
            // Printed per pid because the next step is a per-pid question: a row the ledger still
            // holds releases with one more command, a row it provably dropped does not. Naming the
            // pid in the command is what keeps a rerun aimed at this process rather than every row.
            let lever: String = match row {
                Row::Recorded => {
                    let pid = t.pid;
                    t!(
                        "记录仍在账本，重跑 `throttle --off --pid {pid}` 即可",
                        "its row is on the ledger, so `throttle --off --pid {pid}` finishes it"
                    )
                }
                Row::Absent => {
                    // Whether the class is back decides which lever reaches this pid: a row-less pid
                    // still at IDLE has to be put back by hand, while one whose class came back owes
                    // only the power hint — and the batch summary cannot say that for a mixed set, so
                    // the command is named here, per pid.
                    let pid = t.pid;
                    if power_override_names(t.priority, *now) {
                        t!(
                            "账本已无记录，用 `throttle --off --pid {pid} --force-power` 清除节能节流",
                            "no row is left on the ledger, so `throttle --off --pid {pid} --force-power` clears the power throttle"
                        )
                    } else if *back {
                        // Its class reads back exactly as the row saved it, and the row saved IDLE: the
                        // shape of a process this call found already idling. The override refuses it, so
                        // the only note that helps says which lever has to move by hand.
                        t!(
                            "账本已无记录，而它记的原值就是 IDLE，`throttle --off --pid {pid} --force-power` 会拒绝这样的进程，请先把优先级手工设回真实值",
                            "no row is left on the ledger and the class it saved was IDLE itself, so `throttle --off --pid {pid} --force-power` refuses this pid — give it a real class by hand first"
                        )
                    } else {
                        t!("账本已无记录", "no row is left on the ledger")
                    }
                }
                Row::Unreadable => t!(
                    "账本未能读到，记录是否在账未知",
                    "the ledger could not be read"
                ),
                // The refusal is the whole answer: there is no row to retry against and no lever on the
                // process to lift, so naming a command here would send the operator to write something
                // that needs no writing.
                Row::Spent => t!("无需再操作", "nothing is left to do"),
            };
            format!("{r} [{}] — {left}，{lever}", recovery_hint(t))
        })
        .collect::<Vec<_>>()
        .join("; ");
    let rec = row_state.iter().filter(|r| **r == Row::Recorded).count();
    // Rows the retry could not place because the ledger would not open. The file then says nothing
    // about whether these throttles have an undo on it, and `--force-power` is a claim about exactly
    // that, so a batch containing one cannot be pointed at the flag.
    let blind = row_state.iter().filter(|r| **r == Row::Unreadable).count();
    // Pids the ledger proved are no longer under the limit. They are out of the batch's next step: a
    // summary that counts them alongside the ones needing a hand restore tells the operator to change a
    // priority that is already back.
    let spent = row_state.iter().filter(|r| **r == Row::Spent).count();
    let need = owed_n - spent;
    let spent_clause = if spent == 0 {
        String::new()
    } else {
        t!(
            "；另有 {spent} 个经账本核对确认限速已解除",
            "; {spent} more the ledger checked and found already released"
        )
    };
    // A pid owes nothing but the power hint once the override can actually be run against it: the class
    // provably back, provably not IDLE, and its row provably gone. No half is enough alone — a row the
    // ledger holds reaches both levers with one ordinary `--off`, an unreadable file proves neither
    // side, and a process still sitting at IDLE gets refused by the flag, so counting it here would have
    // the summary recommend a command the per-pid note says cannot run.
    let hint = owed
        .iter()
        .zip(&now)
        .zip(&row_state)
        .filter(|(((t, _, _), n), row)| {
            power_override_names(t.priority, **n) && matches!(**row, Row::Absent)
        })
        .count();
    // A row that made it back onto the ledger is a release a later run can finish; one that did not
    // is recoverable only by hand. Both claims are checked per pid rather than inferred from the
    // write error, which describes the attempt and not the state of the file.
    let next = if need == 0 {
        ts!(
            "它们经账本逐条核对，限速均已解除，无需再恢复",
            "the ledger checked each one and every limit is already off, so nothing is left to restore"
        )
    } else if rec == need {
        ts!(
            "记录已重新写入，可重跑 `throttle --off` 继续恢复",
            "their rows are recorded again, so re-run `throttle --off` to finish the release"
        )
    } else if blind > 0 {
        ts!(
            "上面按进程注明了各自的下一步；注明账本未能读到的那些，先确认 state.json 可读，再决定用哪条命令",
            "the notes above give each pid its own next step; for the ones marked as an unreadable ledger, check that state.json can be read before choosing a command"
        )
    } else if hint == need {
        // Not one class is left to put back and not one row is left on the ledger, so the only lever
        // still moving is the power-throttle request. The flag is named because the ledger no longer
        // proves this tool made it, which is the operator's call to make, not ours. Run it while the
        // process is still the one being described: a pid that changes hands in between is a write
        // aimed at a stranger, and the age the command prints is what shows it.
        ts!(
            "它们的优先级已回到非 IDLE 的原值，且账本确已无记录，用 `throttle --off --pid <N> --force-power` 清除节能节流（故需显式确认；仍停在 IDLE 的进程会被它拒绝）",
            "their priority classes are back to a non-IDLE value and the ledger holds no row for them, so `throttle --off --pid <N> --force-power` clears the power throttle (hence the explicit flag; a process still at IDLE is refused by it)"
        )
    } else if hint > 0 {
        // A mixed batch, so the sentence cannot name one command: some rows are on the ledger, some are
        // gone with the class still on them, and some are confirmed gone with only the power hint left.
        // Each pid above carries its own instruction; this says so rather than pointing the batch at one.
        ts!(
            "上面按进程注明了各自的下一步：仍留有记录的，重跑 `throttle --off --pid <N>`；注明已无记录又仍停在 IDLE 的，请立即手动恢复优先级；注明账本确无记录且优先级已回到非 IDLE 的原值的，用 `throttle --off --pid <N> --force-power` 清除节能节流（仍停在 IDLE 的进程会被它拒绝）",
            "the notes above give each pid its own next step: a row that survived finishes with `throttle --off --pid <N>`; one marked as holding no row and still sitting at IDLE needs its class restored by hand now; one marked back at a non-IDLE class of its own with no row on the ledger takes `throttle --off --pid <N> --force-power` (the override refuses a process still at IDLE)"
        )
    } else if rec > 0 {
        ts!(
            "上面按进程注明了各自的下一步：仍留有记录的，重跑 `throttle --off --pid <N>`；注明已无记录又仍停在 IDLE 的，请立即手动恢复优先级",
            "the notes above give each pid its own next step: a row that survived finishes with `throttle --off --pid <N>`, and one marked as holding no row and still sitting at IDLE needs its class restored by hand now"
        )
    } else {
        ts!(
            "请立即手动恢复这些优先级",
            "restore those classes by hand now"
        )
    };
    Err(anyhow::anyhow!(t!(
        "{e} — 已回滚，但有 {need} 个进程未完全恢复{spent_clause}：{detail}；{next}",
        "{e} — rollback left {need} pid(s) unfinished{spent_clause}: {detail}; {next}"
    )))
}

/// Add one more unfinished pid to the sentence the exit error is built from.
///
/// The batch used to have a single state write and therefore one error for it; each pid is finalised
/// on its own now, so two pids can fail the same step for two reasons and the operator has to see both.
fn note_record_err(prev: Option<String>, e: String) -> String {
    match prev {
        None => e,
        Some(p) => format!("{p}; {e}"),
    }
}

/// Whether `--force-power` has anything to do to a process whose class reads back as `current`.
///
/// The override clears a power-throttle request only from a process it can *show* is free of IDLE: a
/// class still sitting at IDLE has no original for the release to name, and `clear_power_only` writes
/// nothing there. So a pid whose row recorded no class — the shape of a process found idling — cannot
/// be pointed at the flag from the ledger alone, and neither can one whose class stopped reading back.
fn power_override_reaches(current: Option<u32>) -> bool {
    current.is_some_and(|v| v != enforce::throttle::IDLE_CLASS)
}

/// Whether [`throttle_cmd`]'s batch note may name the override for a row that saved `saved` and a
/// process now reading `current`. Both halves are needed: the class has to be provably back (a pid
/// still at IDLE owes a hand restore, not a hint clear), and the value it came back to must not itself
/// be IDLE — which is what a row journaling an already-idling process records.
fn power_override_names(saved: u32, current: Option<u32>) -> bool {
    current == Some(saved) && power_override_reaches(current)
}

/// What it takes to undo a throttle without the ledger: the pid and the class it had before we
/// touched it. The number is printed as the flag value because `pri_name` has no arm for every
/// class the OS can return.
fn recovery_hint(t: &enforce::throttle::Target) -> String {
    format!(
        "pid {} was {} (0x{:04x})",
        t.pid,
        pri_name(t.priority),
        t.priority
    )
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

/// Whether a ledger row still owes an undo after a release sweep. A row this run never acted on is
/// somebody else's work — a second shell can throttle a pid, or restate one, between `load_state`
/// and this write — so only a row the sweep confirmed finished may be dropped.
///
/// Matched on the whole record, not the pid: a reused number has one row per throttled instance, and
/// comparing a live row against the first row found for that pid decided with the expired one's
/// bytes. That kept an already-restored row on the ledger and failed the command, while the row that
/// still described a throttled process was the one dropped.
///
/// Equality of contents is still not equality of acts. A second `throttle` can read the class this
/// sweep restored, apply IDLE again, and save a record whose every field matches the row just
/// released — same pid, same stamp, same original class, same power flag. Deciding from bytes calls
/// that new throttle finished work and deletes its only undo, leaving the process soft-limited with
/// nothing to release it from. The claim separates the two, and a row nobody stamped falls back to
/// the byte-for-byte rule.
fn throttle_row_owed(
    row: &enforce::throttle::Target,
    done: &[enforce::throttle::Target],
    failed: &[enforce::throttle::Target],
) -> bool {
    !done.iter().any(|d| d.retires_by_record(row))
        || failed.iter().any(|f| f.retires_by_record(row))
}

/// Every ledger row naming this pid, in ledger order. The record is per throttled *instance*, so a
/// reused number can hold two: one for the process that exited, one for whatever stands on the pid now.
/// Releasing only the first reported `released 1/1` and left the live process at IDLE.
///
/// With no row there is no saved class to restore, and inventing one would be a privilege change
/// dressed as a restore; the blind row is only what `release_all` reports its refusal against.
/// The rows `throttle --off` is written against for one pid, and whether the ledger actually holds them.
///
/// The second half is not a detail: a pid with no row still needs a row-shaped value for the sweep to
/// report its refusal against, and that placeholder is the only thing telling the caller that nobody ever
/// claimed this process. Handing back one list without saying so let the power-throttle fallback treat "no
/// record" as "a record with nothing to restore", and the command cleared a policy it had no evidence of
/// owning.
fn release_rows(
    recorded: &[enforce::throttle::Target],
    pid: u32,
    created: u64,
) -> (Vec<enforce::throttle::Target>, bool) {
    let rows: Vec<enforce::throttle::Target> =
        recorded.iter().filter(|x| x.pid == pid).copied().collect();
    if !rows.is_empty() {
        return (rows, true);
    }
    (
        vec![enforce::throttle::Target {
            pid,
            created,
            priority: 0,
            power: false,
            claim: 0,
        }],
        false,
    )
}

/// How long a process behind a creation stamp has been running, in the coarse units an operator compares
/// against their own memory of what they started.
///
/// The stamp is a Windows FILETIME — 100 ns ticks since 1601-01-01 — and only its difference from now is
/// wanted here, which keeps the calendar out of it. `?` is the honest answer for the stamp
/// `procs::created` returns when a process is gone or will not say.
fn instance_age(created: u64) -> String {
    const EPOCH_TICKS: u64 = 116_444_736_000_000_000;
    if created == 0 {
        return "?".into();
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| EPOCH_TICKS + u64::try_from(d.as_micros()).unwrap_or(0) * 10)
        .unwrap_or(created);
    age_of_secs(now.saturating_sub(created) / 10_000_000)
}

/// The pure half of [`instance_age`], so the shape of the answer is testable without a live process.
fn age_of_secs(secs: u64) -> String {
    let (h, m) = (secs / 3600, (secs % 3600) / 60);
    if h > 0 {
        format!("{h}h {m:02}m")
    } else if m > 0 {
        format!("{m}m {}s", secs % 60)
    } else {
        format!("{secs}s")
    }
}

fn unblock_all_cmd() -> anyhow::Result<()> {
    let mut out = Vec::new();
    // What the switch was asked to undo and did not: one line each, and the reason the command ends
    // in an error. A script that reads exit 0 as "the machine is clear" must not see that while a
    // filter is still dropping traffic or a pid is still at IDLE.
    let mut owed: Vec<String> = Vec::new();
    let mut wfp_clean = true;
    match enforce::wfp::Guard::open() {
        Ok(g) => {
            // A filter the engine refused to delete is still dropping traffic, so it is reported
            // here rather than counted as removed. A failed enumeration is not a reason to stop:
            // the hosts sinkhole and the throttled pids are independent halves, and an operator
            // running `unblock-all` because the machine is unusable needs all three attempted.
            match g.unblock_all() {
                Ok((n, failed)) => {
                    out.push(format!("removed {n} filter(s)"));
                    if !failed.is_empty() {
                        wfp_clean = false;
                        owed.push(format!("{} WFP filter(s) still installed", failed.len()));
                        out.push(format!("  {} could not be deleted:", failed.len()));
                        for f in failed.iter().take(5) {
                            out.push(format!("  {f}"));
                        }
                    }
                    // The endpoint records are settled against the store, not against a list read
                    // before the sweep: a rule another shell reinstalled while the engine was being
                    // walked came off with the older copy, and its row would otherwise stay behind as
                    // the owner of an address nothing cuts. A filter the engine refused to delete is
                    // still installed, and still holds its row — which is why this runs whatever the
                    // delete count says, and why a surviving row is reported rather than silent.
                    match guard::sweep_pins(&g) {
                        Ok(s) => {
                            if s.retired > 0 {
                                out.push(format!(
                                    "state: retired {} endpoint record(s) with the sweep",
                                    s.retired
                                ));
                            }
                            if s.kept > 0 {
                                out.push(format!(
                                    "state: kept {} endpoint record(s) whose rule is still installed",
                                    s.kept
                                ));
                            }
                            if !s.opaque.is_empty() {
                                let first = s.opaque[0].clone();
                                owed.push(format!(
                                    "{} endpoint rule(s) could not be read back, so every endpoint record stayed (for example {first})",
                                    s.opaque.len()
                                ));
                            }
                        }
                        Err(e) => {
                            owed.push(format!("the endpoint records could not be pruned: {e}"));
                            out.push(format!("state: {e}"));
                        }
                    }
                }
                Err(e) => {
                    wfp_clean = false;
                    owed.push(format!("WFP filters were not touched: {e}"));
                    out.push(format!("wfp: not touched ({e})"));
                }
            }
        }
        Err(e) => {
            wfp_clean = false;
            owed.push(format!("WFP filters were not touched: {e}"));
            out.push(format!("wfp: not touched ({e})"));
        }
    }
    if let Some(f) = hosts::path() {
        match hosts::clear(&f) {
            Ok(gone) if gone.is_empty() => match hosts::is_ours(&f) {
                Ok(true) => out.push("hosts: our region was already empty".into()),
                Ok(false) => out.push(format!("hosts: {} is untouched", f.display())),
                Err(e) => out.push(format!(
                    "hosts: cannot tell whether {} was ever edited: {e}",
                    f.display()
                )),
            },
            Ok(gone) => out.push(format!(
                "hosts: removed {} sinkholed endpoint(s) from {}",
                gone.len(),
                f.display()
            )),
            Err(e) => {
                owed.push(format!(
                    "hosts region of {} is still in place: {e}",
                    f.display()
                ));
                out.push(format!("hosts: {e}"));
            }
        }
    }
    let (pids, blocked) = guard::load_state();
    let (rel, ledger) = guard::release_retire(&pids);
    if let Err(e) = ledger {
        // Restored processes whose rows the file could not be told about. The rows survive, and the
        // prune below is a second attempt at the same claim-aware retirement, so this is reported
        // rather than counted as unfinished work: a write that fails again lands in `owed` there.
        out.push(format!("state: {e}"));
    }
    let failed: Vec<enforce::throttle::Target> = rel.failed.iter().map(|(t, _)| *t).collect();
    out.push(format!("released {} throttled process(es)", rel.done.len()));
    for (row, e) in rel.failed.iter().take(3) {
        out.push(format!("  pid {}: {e}", row.pid));
    }
    if !failed.is_empty() {
        owed.push(format!(
            "{failed_n} pid(s) still throttled",
            failed_n = failed.len()
        ));
    }
    if !blocked.is_empty() {
        out.push(format!("had blocked: {}", blocked.join(", ")));
    }
    if let Some(p) = Config::state_path() {
        // Pruned under the ledger's own lock, and only row by row: deleting the file after a
        // partial release destroyed the last copy of those processes' original priority class, and
        // filtering on the earlier snapshot threw away records this command never acted on.
        let r = guard::with_state(|st| {
            st.throttled
                .retain(|t| throttle_row_owed(t, &rel.done, &failed));
            if wfp_clean {
                st.blocked.clear();
                st.hosts.clear();
            }
            st.throttled.len()
        });
        match r {
            Ok(0) => {}
            Ok(left) => {
                owed.push(format!("{left} throttle record(s) still owed"));
                out.push(format!(
                    "state: kept {} ({left} throttle record(s) still undoable)",
                    p.display()
                ));
            }
            Err(e) => {
                owed.push(format!("state: {e}"));
                out.push(format!("state: {e}"));
            }
        }
    }
    println!("{}", out.join("\n"));
    if !owed.is_empty() {
        anyhow::bail!("unblock-all did not finish: {}", owed.join("; "));
    }
    Ok(())
}

/// Whether two ledger rows name the same endpoint filter. The protocol is part of the identity, so
/// an any-protocol pin and a TCP pin on one address and port are two rules, not one rule recorded
/// twice.
fn same_endpoint(a: &guard::Pin, b: &guard::Pin) -> bool {
    a.ip == b.ip && a.port == b.port && a.proto == b.proto
}

/// Which of a domain's recorded pins this command may lift: the port the operator named, and not an
/// endpoint a domain that is still blocked also claims. The rest stay in the record — a port the
/// command passed over is a later run's work, and a shared endpoint belongs to the other name until
/// that one is lifted. `read_pins` counts only live claims, so releasing the last name on an
/// endpoint really does reach its filter. The caller counts what stays from the ledger itself, so
/// this answers only the question it is asked.
fn split_pins(mine: &[guard::Pin], shared: &[guard::Pin], port: Option<u16>) -> Vec<guard::Pin> {
    mine.iter()
        .filter(|p| port.is_none_or(|w| p.port == Some(w)))
        .filter(|p| !shared.iter().any(|q| same_endpoint(p, q)))
        .cloned()
        .collect()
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
        let file = hosts_path()?;
        let n = hosts::remove(&file, std::slice::from_ref(&d))?;
        println!(
            "hosts: {} {d} from {}",
            if n == 0 { "no entry for" } else { "removed" },
            file.display()
        );
        // The live-address half comes out of the undo record, never from a fresh lookup: hosts now
        // answers this name with the sinkhole, so re-resolving would lift the wrong address, and a
        // name that has left DNS could not be lifted at all.
        //
        // The record is read, not emptied. Until a filter is confirmed gone the row that names it has
        // to stay on disk, so a run that stops after the hosts edit still leaves an undo instead of a
        // live filter that nothing can lift by name.
        //
        // Which is why a record that cannot be read ends the command rather than standing in for an
        // empty one: the address list is the only thing that names the installed filters, so
        // substituting "no pins" here walks away from them, prints that there is nothing recorded,
        // and exits 0 with traffic still being cut. The rows are untouched, so the command is worth
        // running again once the ledger is readable.
        let (pins, shared) = match guard::read_pins(&d) {
            Ok(v) => v,
            Err(e) => {
                anyhow::bail!(t!(
                    "{e} — {d} 的 hosts 项已处理，但地址记录读不到，端点过滤器未解除；修好台账后重跑本命令",
                    "{e} — the hosts entry for {d} is dealt with, but its address record could not be read, so no endpoint filter was lifted; repair the ledger and re-run"
                ))
            }
        };
        let lift = split_pins(&pins, &shared, port);
        let mut done: Vec<guard::Pin> = Vec::new();
        let mut missed = 0usize;
        let mut removed = 0usize;
        // What this command was asked to undo and did not, in the order the operator reads it.
        let mut owed: Vec<String> = Vec::new();
        if !lift.is_empty() {
            match enforce::wfp::Guard::open() {
                Err(e) => {
                    println!("wfp: {} pinned address(es) left in place ({e})", lift.len());
                    missed = lift.len();
                }
                Ok(g) => {
                    for p in &lift {
                        let a = match p.ip.parse::<IpAddr>() {
                            Ok(a) => a,
                            // A record this command cannot name cannot be lifted either, so it is
                            // kept rather than dropped on the floor.
                            Err(e) => {
                                println!("wfp: {} is not an address ({e}), record kept", p.ip);
                                missed += 1;
                                continue;
                            }
                        };
                        // `release_pin` rather than `unblock_remote`: this row names one rule, and a
                        // second blocked domain can hold a narrower rule on the same address, which
                        // an address-wide release would lift along with it.
                        match g.release_pin(a, p.port, p.proto) {
                            Ok(x) => {
                                removed += x;
                                done.push(p.clone());
                            }
                            Err(e) => {
                                println!(
                                    "wfp: {a}{}: {e}",
                                    p.port.map(|y| format!(":{y}")).unwrap_or_default()
                                );
                                missed += 1;
                            }
                        }
                    }
                }
            }
        }
        let skip = shared.len();
        if skip > 0 {
            println!(
                "wfp: left {skip} endpoint(s) alone — another blocked domain names the same address"
            );
        }
        // Rows leave the record only for a reason this sweep can account for: the filter behind them
        // is confirmed gone, or — asked to release the whole name with nothing owed — they were
        // handed to another *still blocked* domain, whose own row is what lifts that filter later.
        // Keeping our copy of it would strand the endpoint: it no longer counts as a shared claim
        // once that other name is released, so no sweep would ever delete the filter. Everything the
        // command was not asked to touch, and everything it tried and failed to lift, stays by
        // default; and `retire_pins` re-checks the handover against the ledger at commit, because a
        // second release of the other name can be running at the same moment and both of them would
        // otherwise retire the row that keeps an installed filter named.
        let handed = if port.is_none() && missed == 0 {
            shared.clone()
        } else {
            Vec::new()
        };
        // Counted from the name's whole row set until the ledger says otherwise. The rows this
        // release passed over are only part of what is recorded: a failed write leaves the rows
        // behind the filters it *did* lift on disk too. Reporting that smaller number as "still
        // recorded" would tell the operator the ledger is nearly clean at the moment it still names
        // every filter, and the branch below would drop the name that owns them.
        let mut kept = pins.len();
        let mut pruned = false;
        match guard::retire_pins(&d, &done, &handed) {
            Ok(left) => {
                kept = left;
                pruned = true;
            }
            Err(e) => {
                println!(
                    "state: {e} — {kept} pin(s) for {d} could not be pruned, re-run to retire them"
                );
                owed.push(format!("the ledger could not be updated: {e}"));
            }
        }
        // The name leaves the ledger only once the prune actually succeeded and left nothing of it
        // behind. A port-scoped release drops the hosts entry for the whole name and keeps the
        // addresses it passed over, and a failed write leaves every row where it was; dropping the
        // name in either case orphans rows on the ledger under a domain the record says is clear,
        // with no command left that finds their filters by name.
        if pruned && kept == 0 && missed == 0 {
            if let Err(e) = guard::forget_host(&d) {
                println!("state: {e}");
            }
        }
        if missed > 0 {
            owed.push(format!(
                "{missed} endpoint(s) still cut or still recorded ({removed} lifted)"
            ));
        }
        if missed == 0 {
            if pins.is_empty() {
                println!(
                    "wfp: no address record for {d} — if a port rule was installed by hand, lift it with `unblock --ip <addr>` or `unblock-all`"
                );
            } else {
                println!("wfp: {removed} filter(s) removed for {d}");
            }
            // Only a ledger this command actually rewrote can be quoted back as holding rows that
            // still have a filter behind them. When the write failed, the line above already says the
            // rows could not be pruned; a second one pointing at a wider release would send the
            // operator after filters that are already gone.
            if pruned && kept > 0 {
                println!("state: kept {kept} pin(s) for {d}; release the rest with a wider `unblock --domain {d}`");
                // A port-scoped release is *meant* to leave the whole-address rows standing, so the
                // line above is the whole of it. An unscoped one asked for the name to be open again:
                // rows that survive its own prune name endpoints it could not account for, and every
                // one of them is a filter the store still holds — the retire was made against this
                // sweep's list, and `retire_pins` re-checks the handover before it drops a row. A
                // script reading exit 0 takes the name released, which is the claim the line below is
                // the only place left to contradict.
                if port.is_none() {
                    owed.push(format!(
                        "{kept} endpoint(s) for {d} still recorded after an unscoped release"
                    ));
                }
            }
        } else {
            println!("state: kept {kept} pin(s) for {d}; re-run once the engine is reachable");
            println!("wfp: {removed} filter(s) removed, {missed} still owed");
        }
        // Same rule `unblock-all` states: a script that reads exit 0 as "this name is open again"
        // must not see it while a persistent filter is still dropping traffic.
        if let Some(first) = owed.first() {
            let olen = owed.len();
            anyhow::bail!(t!(
                "{d} 的解除未完成：{first}（共 {olen} 项）",
                "the release of {d} did not finish: {first} ({olen} item(s) owed)"
            ))
        }
        return Ok(());
    }
    let guard = enforce::wfp::Guard::open()?;
    if let Some(a) = ip {
        // A rule is identified by its name rather than a handle, which is what lets one process undo
        // the work of another. `--port` narrows the undo to that port: an operator who installed a
        // whole-address cut and a single-port cut does not want the first deleted by a command that
        // named the second, so the port-less spelling is only swept when no port was given.
        let n = guard.unblock_remote(a, port, None)?;
        // The rows come out with the filters. Leaving them behind is what made the row-only claim
        // rule in `guard::shared_live` strand an endpoint: a release of the *other* name that
        // resolves there keeps refusing to delete a filter that is already gone.
        //
        // Asked of the engine rather than of `n`, and every time: a `block --domain` that installs this
        // address again while this command runs has its row kept, because the row's filter is standing,
        // and the retry of a release that lost its state write has its cleanup finished even though the
        // sweep found nothing left to delete.
        let mut stale: Option<String> = None;
        let mut left_rows = 0usize;
        match guard::retire_endpoint(&guard, a, port) {
            Ok(0) => {}
            Ok(left) => {
                left_rows = left;
                println!("state: {left} row(s) still recorded for {a}");
            }
            Err(e) => {
                let why = e.to_string();
                println!("state: {why} — endpoint rows for {a} may still be recorded");
                stale = Some(why);
            }
        }
        println!(
            "{} {a}{} — {n} filter(s) removed",
            if n > 0 {
                "unblocked"
            } else {
                "nothing installed for"
            },
            port.map(|p| format!(":{p}")).unwrap_or_default()
        );
        match guard.list() {
            Err(e) => println!("  cannot list what is left: {e}"),
            Ok(fs) => {
                let rest: Vec<&enforce::wfp::FilterInfo> =
                    fs.iter().filter(|f| names_addr(&f.name, a)).collect();
                if !rest.is_empty() {
                    println!("  {} filter(s) still name {a}:", rest.len());
                    for f in rest.iter().take(5) {
                        println!("  {}", f.name);
                    }
                    if rest.len() > 5 {
                        println!("  … and {}", rest.len() - 5);
                    }
                }
            }
        }
        // Same discipline as `unblock --domain` and `unblock-all`: a caller that reads exit 0 takes
        // the ledger for settled, and rows naming filters that are already gone are the seed of the
        // strand this command was run to clear. The lift itself is reported above either way.
        if let Some(why) = stale {
            let addr = a.to_string();
            anyhow::bail!(t!(
                "{addr} 已解除 {n} 条过滤器，但端点记录未能清理：{why}",
                "{addr} lost {n} filter(s) but its endpoint rows could not be pruned: {why}"
            ))
        }
        // A port-less release asked for the address to be open, and the retire only keeps a row the
        // engine still holds a filter for — or one whose conditions could not be read back to prove
        // otherwise. `--port` is excluded: it leaves the whole-address rows standing on purpose.
        if port.is_none() && left_rows > 0 {
            let addr = a.to_string();
            anyhow::bail!(t!(
                "{addr} 仍留有 {left_rows} 条端点记录，其过滤器未能确认已清除",
                "{addr} still has {left_rows} endpoint row(s) whose filters are not proven gone"
            ))
        }
        return Ok(());
    }
    // The filter's identity is the folded path `block` installed it under, so the undo folds the
    // same way: `unblock --image C:\Apps\Sub\..\node.exe` names one rule with `..`, `.` and any
    // trailing dots still in the text, finds nothing keyed on that spelling, and reports "no block
    // installed" for a filter that is cutting traffic right now.
    let mut images: Vec<String> = Vec::new();
    if let Some(i) = image {
        images.push(config::resolved_image(&i.to_string_lossy())?);
    }
    if let Some(n) = name {
        for info in procs::snapshot()
            .values()
            .filter(|i| name_answers(&i.name, &n))
        {
            if info.image.is_empty() {
                continue;
            }
            // A path read off a live process is worth trying even if this build cannot fold it,
            // which is not true of a path the operator typed.
            let folded = config::resolved_image(&info.image).unwrap_or_else(|_| info.image.clone());
            if !images.contains(&folded) {
                images.push(folded);
            }
        }
    }
    if images.is_empty() {
        anyhow::bail!("unblock needs --image, a running --name, --ip or --domain");
    }
    let mut owed: Vec<String> = Vec::new();
    for i in &images {
        // A datagram cut and a full block are different filter families with different names, so
        // one `unblock` has to try both: the operator cannot remember which rung was applied.
        match (guard.unblock_app(i), guard.unblock_udp(i)) {
            (Ok(a), Ok(b)) if a + b > 0 => {
                println!("unblocked {i} — {a} full filter(s), {b} udp filter(s) removed")
            }
            (Ok(_), Ok(_)) => println!("no block installed for {i}"),
            (Err(e), _) | (_, Err(e)) => {
                eprintln!("[unblock] {i}: {e}");
                owed.push(format!("{i}: {e}"));
            }
        }
    }
    // An engine that refused the deletion left the cut in place, and the command has to say so with
    // its exit code as well as its text: `unblock` is what a script runs to prove traffic is open.
    if let Some(first) = owed.first() {
        let n = owed.len();
        anyhow::bail!(t!(
            "{n} 个镜像的过滤器未能删除，首个：{first}",
            "{n} image(s) kept their filters, first: {first}"
        ))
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
        cfg.interval_secs = i;
    }
    // `--lang` wins over the file, and the file is what the panel writes back, so a saved
    // config reproduces the run it came from.
    if let Some(l) = lang {
        cfg.language = l;
    }
    // Checked after the override: the number that runs is the merged one, and `guard` has already
    // handed this config to a sampler by the time it is used.
    cfg.check()?;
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

/// Fetch, inspect, or drop a subscribed rule list.
///
/// Nothing here decides what the guard enforces: it moves bytes into the cache and reports what they
/// turned into. Enabling a cached list is the config's job (`feeds` plus `use_feeds`), because the
/// alternative is a command that silently changes what an elevated process cuts.
fn feed_cmd(
    url: Option<String>,
    pin: Option<String>,
    show: bool,
    json: bool,
    forget: bool,
    all: bool,
) -> anyhow::Result<()> {
    let cfg = match Config::default_path().filter(|p| p.exists()) {
        Some(p) => Config::load(&p).unwrap_or_else(|e| {
            eprintln!("[config] {}: {e}", p.display());
            Config::default()
        }),
        None => Config::default(),
    };
    // `--show` reads the cache and nothing else, so it still answers on a machine with no network.
    if show || (url.is_none() && !forget && !all) {
        return feed_show(&cfg, url.as_deref(), json);
    }
    if forget {
        let targets: Vec<String> = match (&url, all) {
            (Some(u), _) => vec![u.clone()],
            // Every URL the cache holds, read off the sidecars rather than off the config: a list removed
            // from the file is the one nobody would name by hand, and a declared URL that was never fetched
            // has nothing on disk to drop.
            (None, true) => rules::feed::cached_urls(),
            (None, false) => {
                anyhow::bail!(t!(
                    "删除订阅缓存需要 --url，或明确用 --all 删除全部",
                    "dropping a cached feed needs --url, or --all to mean every cached one"
                ))
            }
        };
        let mut left: Vec<String> = Vec::new();
        let mut gone: Vec<String> = Vec::new();
        // Held apart from `left` until the sweep below has run: a body that refused the pointer-driven drop
        // can be taken seconds later by the grouped one, and a failure this command exits on has to be one
        // the disk still agrees with.
        let mut refused: Vec<(String, String)> = Vec::new();
        for u in &targets {
            let why = rules::feed::shown_url(u);
            match rules::feed::forget(u) {
                Ok(()) => gone.push(why),
                Err(e) => refused.push((u.clone(), format!("{why}: {e}"))),
            }
        }
        // Whatever the pointers could not account for: a generation whose sidecar is truncated or missing
        // never reaches `cached_urls`, and a cleanup that exits successfully with it still in the cache
        // directory is a cleanup step that got reported as finished. One hold per feed covers a body and its
        // pointer together, so a refresh running beside this cannot have a new generation deleted out from
        // under it.
        if url.is_none() && all {
            let (swept, kept) = rules::feed::forget_all();
            gone.extend(swept);
            left.extend(kept);
            // Reconciled against the sweep rather than trusted from the earlier attempt: the grouped pass
            // takes one hold per feed and retries what the pointer-driven drop could not, so a name whose
            // files are gone now was a failure a moment ago and is not one the operator has to act on.
            for (u, line) in refused.drain(..) {
                if rules::feed::still_cached(&u) {
                    left.push(line);
                } else {
                    gone.push(rules::feed::shown_url(&u));
                }
            }
        }
        for (_, line) in refused {
            left.push(line);
        }
        // The same rule as everywhere else in this command: `--json` answers with one document on stdout
        // and nothing else, so the prose below — including which names are still on disk — goes to stderr.
        if json {
            for l in &left {
                eprintln!("{l}");
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "dropped": gone, "left": left,
                }))?
            );
        } else {
            for l in &left {
                println!("{}", t!("未删除 {l}", "not dropped {l}"));
            }
            for d in &gone {
                println!("{}", t!("已删除缓存：{d}", "cache dropped: {d}"));
            }
            println!(
                "{}",
                t!(
                "缓存删掉不等于解除处置：已经写进 hosts 的域名用 unblock --domain 或 unblock-all 还原",
                "dropping a cache is not a release: names already in the hosts file go back through \
                 `unblock --domain` or `unblock-all`"
            )
            );
        }
        // A command that says what it could not do and still exits 0 is a cleanup step that gets
        // reported as finished. The names that are still on disk are the part worth a non-zero exit.
        if !left.is_empty() {
            let n = left.len();
            let list = left.join(", ");
            anyhow::bail!(t!(
                "{n} 份订阅缓存没有删掉：{list}",
                "{n} cached feed(s) could not be dropped: {list}"
            ));
        }
        return Ok(());
    }
    let targets: Vec<String> = match &url {
        Some(u) => vec![u.clone()],
        None => feed_list(&cfg),
    };
    if targets.is_empty() {
        anyhow::bail!(t!(
            "配置里没有订阅地址：在 config.json 的 \"feeds\" 里写一个 https 清单地址",
            "the config names no feed: put an https list URL in \"feeds\" in config.json"
        ));
    }
    let mut failed = 0usize;
    let mut docs: Vec<rules::feed::Meta> = Vec::new();
    for u in &targets {
        match rules::feed::fetch(u, pin.as_deref()) {
            Ok((meta, _)) => {
                let declared = cfg.feeds.iter().any(|x| x == &meta.url);
                if json {
                    // The receipt is printed on the same stdout a dashboard keeps, and a private list is
                    // often addressed `list.json?token=…`: what leaves here is the report projection, not
                    // the string the cache is named after.
                    docs.push(meta.for_report());
                } else {
                    print_feed_fetched(&meta, cfg.use_feeds, declared);
                }
            }
            Err(e) => {
                failed += 1;
                // A rejected URL is repeated through `shown_url`, not as typed: the one string a
                // subscription can carry that must not reach a scrollback is a `user:token@` in front of
                // the host, and this line is exactly where an operator looks.
                let why = rules::feed::shown_url(u);
                if json {
                    eprintln!(
                        "{}",
                        t!("订阅 {why} 失败：{e}", "the feed {why} failed: {e}")
                    );
                } else {
                    println!(
                        "{}",
                        t!("订阅 {why} 失败：{e}", "the feed {why} failed: {e}")
                    );
                    // The only claim this line can make is the one the disk supports. A refresh that lost its
                    // pointer may still have a generation readable beside it, and a cache with neither leaves
                    // nothing to load; asserting either answer without asking is how a failure receipt ends up
                    // contradicting `feed --show` on the same machine. Asked through `load`, not through the
                    // sidecar: a pointer that parses while its body is gone or no longer matches its digest is
                    // a cache that does not read, and this line is a claim about what a restart can enforce.
                    let holds = rules::feed::load(u).is_ok();
                    println!(
                        "{}",
                        if holds {
                            t!(
                                "上一次的缓存仍读得到，规则表未改动",
                                "the previous cache still reads; no rule table was changed"
                            )
                        } else {
                            t!(
                                "这个订阅当前没有读得出的缓存代，规则表未改动",
                                "this feed has no cached generation that reads right now; no rule table was \
                                 changed"
                            )
                        }
                    );
                }
            }
        }
    }
    // `--json` answers with a document. Prose in front of it is not a courtesy, it is a parse error for
    // whatever piped this into a dashboard.
    if !docs.is_empty() {
        println!("{}", serde_json::to_string_pretty(&docs)?);
        return Ok(());
    }
    if failed == targets.len() {
        anyhow::bail!(t!("{failed} 个订阅全部失败", "all {failed} feed(s) failed"));
    }
    Ok(())
}

/// The URLs a run would fetch: everything the config declares.
fn feed_list(cfg: &Config) -> Vec<String> {
    cfg.feeds.clone()
}

fn feed_show(cfg: &Config, one: Option<&str>, json: bool) -> anyhow::Result<()> {
    let mut metas = rules::feed::cached();
    if let Some(u) = one {
        if let Some(m) = rules::feed::read_meta(u) {
            metas.retain(|x| x.url != m.url);
            metas.push(m);
        }
    }
    if json {
        let out: Vec<_> = metas.iter().map(|m| m.for_report()).collect();
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(());
    }
    if metas.is_empty() {
        println!(
            "{}",
            t!(
                "缓存里没有订阅清单；内置规则照常生效",
                "no subscribed list is cached; the built-in rules stand as they are"
            )
        );
        println!(
            "{}",
            t!(
                "取一份：pcdn-guard feed --url https://…/list.json",
                "fetch one: pcdn-guard feed --url https://…/list.json"
            )
        );
        return Ok(());
    }
    let in_effect = if cfg.use_feeds && !cfg.feeds.is_empty() {
        t!("启用", "enabled")
    } else {
        t!("未启用", "disabled")
    };
    let n = metas.len();
    println!(
        "{}",
        t!(
            "已缓存订阅 {n} 份，当前配置{in_effect}",
            "{n} subscribed list(s) cached; the current config has them {in_effect}"
        )
    );
    for m in &metas {
        let declared = !m.url.is_empty() && cfg.feeds.iter().any(|u| u == &m.url);
        print_feed_meta(m, declared);
    }
    Ok(())
}

/// One cached feed, as a block of lines. The counts are the point: an operator deciding whether to
/// trust a list needs to see what was *dropped* from it, not only what came in.
fn print_feed_meta(m: &rules::feed::Meta, declared: bool) {
    let age = m.shown_age();
    let stale = if m.stale() {
        t!("（已过期）", " (stale)")
    } else {
        String::new()
    };
    let state = if declared {
        t!("配置已声明", "declared in config")
    } else {
        t!("配置未声明", "not declared in config")
    };
    let a = m.shown();
    let r = m.rules;
    let e = m.endpoints;
    let fmt = m.format.clone();
    let b = m.bytes;
    let digest: String = m.sha256.chars().take(16).collect();
    let (d, s2, o, k, p) = (
        m.delivery,
        m.syntax,
        m.over_cap,
        m.shadowed,
        m.process_count,
    );
    println!("  {}", rules::feed::shown_url(&m.url));
    println!(
        "{}",
        t!(
            "    {a}：{r} 条规则 / {e} 个端点，{age}{stale}，{state}",
            "    {a}: {r} rule(s) / {e} endpoint(s), {age}{stale}, {state}"
        )
    );
    println!(
        "{}",
        t!(
            "    指纹 {digest}（{fmt}，{b} 字节）",
            "    digest {digest} ({fmt}, {b} bytes)"
        )
    );
    if d + s2 + o + k + p > 0 {
        println!("{}", t!(
            "    已忽略：分发域名 {d} 条、格式不符 {s2} 条、超出上限 {o} 条、与内置同名 {k} 条、只点名进程 {p} 条",
            "    skipped: {d} delivery name(s), {s2} malformed, {o} over the cap, {k} shadowed by a built-in, \
             {p} naming only a process"
        ));
    }
}

/// What a fetch just produced, and what it will and will not do.
///
/// `enabled` is `use_feeds` and `declared` is whether the config names this URL: a list fetched from the
/// command line is cached but unused, and saying "declared in config" over it would send the operator
/// off to look for a setting they never wrote.
fn print_feed_fetched(m: &rules::feed::Meta, enabled: bool, declared: bool) {
    let host = rules::feed::shown_url(&m.url);
    let r = m.rules;
    let e = m.endpoints;
    let a = m.shown();
    println!(
        "{}",
        t!(
            "订阅已缓存：{host} → {r} 条规则 / {e} 个端点（{a}）",
            "feed cached: {host} → {r} rule(s) / {e} endpoint(s) ({a})"
        )
    );
    println!(
        "{}",
        t!(
        "远程清单只给名字与出处：进程匹配会被去掉，端点进隔离层，要切断它请用 block --domain <域名>；处置仍看本地规则",
        "a remote list supplies names and attribution only: its process matchers are dropped, its endpoints \
         land in the quarantine, and cutting one is your call through `block --domain <name>`; enforcement stays local"
    )
    );
    if !enabled {
        println!(
            "{}",
            t!(
                "本次运行不会加载它：需要 config.json 里 \"use_feeds\": true",
                "no run loads it yet: that needs \"use_feeds\": true in config.json"
            )
        );
    }
    if m.delivery + m.syntax + m.over_cap + m.shadowed + m.process_count > 0 {
        print_feed_meta(m, declared);
    }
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
        println!("\"rules\": null means the built-in registry; name a JSON file there to merge your own rules over it");
        return Ok(());
    }
    match Config::load(&p) {
        // Displaying a file answers the question the operator is really asking: could a run use it.
        // `load` only warns about the stored window, because `guard --interval` can override that one
        // value for one run; this command has no override to offer, so an unusable window has to
        // reach the exit code after the content is shown.
        Ok(mut c) => {
            println!("{}", serde_json::to_string_pretty(&c)?);
            c.check()?;
        }
        Err(e) => {
            // The file is there and does not parse. `guard` refuses to start on such a file instead
            // of guessing, so announcing "running with defaults" here described a fallback no
            // command performs, and a script that trusted the exit code saw success.
            println!("{}: {e}", p.display());
            println!(
                "this is what a run with NO config file would use, not what this file resolves to:"
            );
            println!("{}", serde_json::to_string_pretty(&Config::default())?);
            anyhow::bail!("{} is not usable as a config file", p.display());
        }
    }
    Ok(())
}

/// `status --json`: what the guard can see and touch right now, for a dashboard or a support
/// report. A tray or service front end reads this instead of parsing console text.
#[derive(serde::Serialize)]
struct StatusReport {
    /// The token answer: `true`/`false` when the OS would say, `null` when it would not. Not a
    /// stand-in for the capability fields below — each of those was probed on its own.
    elevated: Option<bool>,
    iface_counters: &'static str,
    etw: &'static str,
    etw_error: Option<String>,
    procs_moving_bytes: usize,
    /// `null` when the sample had no previous reading for the primary adapter: no uplink, not a zero
    /// one. A dashboard that graphs this would otherwise draw an idle link out of a missing counter.
    uplink_mbps: Option<f64>,
    attributed_mbps: f64,
    /// `null` when the window could not bound its own residual — a void subtraction, not a quiet
    /// line. Zero here would be read by a support script as "nothing unexplained".
    unattributed_mbps: Option<f64>,
    rules: usize,
    vendor_rules: usize,
    vendor_domains: usize,
    meeting_floor: usize,
    /// Set when the rules file a run would use could not be read: the counts above are then the built-in
    /// table, which is not the table enforcement matches against. `null` when they are the same table.
    rules_note: Option<String>,
    wfp: &'static str,
    wfp_error: Option<String>,
    filters: Vec<FilterReport>,
    hosts_path: Option<String>,
    hosts_region: bool,
    hosts_entries: Vec<String>,
    hosts_backup: Option<String>,
    throttled: Vec<ThrottleReport>,
    blocked_images: Vec<String>,
    /// Cached subscription lists, as the sidecar describes them. Reported whether or not they are in
    /// effect, and with `feeds_enabled` beside them: a support report that showed only the count of
    /// rules could not tell a fetched list from a built-in one.
    feeds: Vec<rules::feed::Meta>,
    feeds_enabled: bool,
    /// Endpoints and rows the cache holds, summed from the sidecars — a list that was refused at load
    /// still counts here, because these bytes are on disk.
    feeds_cached_rules: usize,
    feeds_cached_endpoints: usize,
    /// What a run would actually merge. The difference between the two pairs *is* the feed that failed;
    /// one number alone cannot say whether an empty table means "never fetched" or "fetched, refused".
    feeds_loaded_rules: usize,
    feeds_loaded_endpoints: usize,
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

/// What a stale cached feed adds to its line.
///
/// The cache decides the age; the run decides whether the content is still in force. Printing the strong
/// phrase beside a list whose rows never reached the table contradicts the line above it — `not loaded` with
/// zero rules — and sends an operator looking for a merge that did not happen.
fn stale_note(used: bool) -> String {
    if used {
        t!(
            "（过期，仍按上次内容）",
            " (stale, last content still used)"
        )
    } else {
        t!("（过期）", " (stale)")
    }
}

fn status_cmd(rules: Option<PathBuf>, json: bool) -> anyhow::Result<()> {
    // Read before the registry and before the JSON branch: the table these counts answer for is the one
    // `Engine::start` builds — `cfg.rules` over the built-ins, subscribed rows after — and both reports answer
    // the same question, one of them machine-parsed: which names on this machine came from somebody else's
    // server, and which of them a run would actually take.
    let mut cfg_said: Option<String> = None;
    let fcfg = match Config::default_path().filter(|p| p.exists()) {
        Some(p) => match Config::load(&p) {
            Ok(c) => Some(c),
            Err(e) => {
                // A diagnostic, not part of the report: `status --json` is what a dashboard reads, and a
                // sentence ahead of the document makes the pipe fail on a machine whose config has a
                // comma in the wrong place. The document carries the same failure in `rules_note`.
                let path = p.display();
                eprintln!("config: {path} is not usable ({e}); feeds reported from the cache only",);
                cfg_said = Some(t!(
                    "配置文件 {path} 不可用（{e}）",
                    "the config file {path} is not usable ({e})"
                ));
                None
            }
        },
        None => None,
    };
    let (reg, rules_note) = status_registry(rules, fcfg.as_ref(), cfg_said.as_deref());
    let hosts_file = hosts::path();
    let hosts_text = hosts_file.as_ref().and_then(|f| std::fs::read(f).ok());
    let sinkholed: Vec<String> = hosts_text
        .as_deref()
        .map(hosts::domains)
        .unwrap_or_default();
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

    // Three privileges, three questions. Reading the interface MIB, starting the ETW kernel session
    // and opening the filter engine each need their own right, so the counter probe is reported as
    // what it is. Naming it `elevated` told an operator who *was* elevated on a host with blocked
    // counters that they were not, and hid the fact behind a lever they had already tried.
    let iface_counters = match nic::snapshot() {
        Ok(_) => "ok",
        Err(_) => "unavailable",
    };
    let elevated = win::elevated();
    let mut etw = "unavailable";
    let mut etw_error: Option<String> = None;
    let mut moving = 0usize;
    // `Option` for the same reason `unattributed_mbps` is one: a window that never read the primary
    // adapter's counter has no uplink figure to report, and `0.0` in a support report reads as an idle
    // line.
    let (mut nic_up, mut tcp_up, mut unattr) = (None::<f64>, 0.0f64, None::<f64>);
    match Sampler::start() {
        Ok(mut s) => {
            let snap = s.sample(2.0);
            etw = "ok";
            moving = snap.procs.len();
            (nic_up, tcp_up, unattr) =
                (snap.nic_up_rate(), snap.tcp_up_total, snap.unattributed_up);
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
    let wfp = if wfp_error.is_none() {
        "ok"
    } else {
        "unavailable"
    };
    let (pids, blocked) = guard::load_state();
    let alive = procs::snapshot();
    let throttled: Vec<ThrottleReport> = pids
        .iter()
        .map(|t| {
            // A name only belongs to the record while the pid still is that instance. After a
            // recycle, printing whoever holds the number would accuse an innocent process of
            // being one we softened, so the row says what it actually is.
            let now = alive.get(&t.pid);
            let same = now.is_some_and(|i| t.created == 0 || i.created == t.created);
            let name = match (now, same) {
                (Some(i), true) => win::trunc(&i.name, 24),
                (_, false) => format!("<pid {} recycled>", t.pid),
                (None, _) => format!("<pid {} gone>", t.pid),
            };
            ThrottleReport {
                pid: t.pid,
                name,
                was: pri_name(t.priority),
                running: same,
            }
        })
        .collect();

    // No config, or a config that declares nothing: the cache is still worth naming, or an operator
    // who fetched a list and then deleted the config sees no trace of either.
    let (feed_rows, feed_metas, feed_notes) = match &fcfg {
        Some(c) if !c.feeds.is_empty() => rules::feed::load_all(&c.feeds),
        _ => (Vec::new(), Vec::new(), Vec::new()),
    };
    let feeds_enabled = fcfg
        .as_ref()
        .is_some_and(|c| c.use_feeds && !c.feeds.is_empty());
    // Two questions, two numbers, read from two places. The sidecars say what the cache *holds* — a list
    // whose body stopped matching its recorded digest is still a cached list, and taking the figure from
    // the load results would report it as never fetched at all. `feed_rows` says what a run would *merge*.
    let on_disk = rules::feed::cached();
    let cached_rules: usize = on_disk.iter().map(|m| m.rules).sum();
    let cached_endpoints: usize = on_disk.iter().map(|m| m.endpoints).sum();
    // Loaded means merged, and merged means *this* table: the engine lays the operator's file over the
    // built-ins first and only then adds the subscribed rows, so a row answering to a local rule's id is
    // cached, counted by its sidecar, and absent from every verdict. Summing `feed_rows` here reported a
    // subscription the run had refused; asking the same registry the merge uses answers with what is in.
    //
    // Held as rows rather than reduced to two totals here, because the per-list line below asks the same
    // question one list at a time.
    let admitted = if feeds_enabled {
        reg.admits(&feed_rows)
    } else {
        Vec::new()
    };
    let (loaded_rules, loaded_endpoints) = (
        admitted.len(),
        admitted.iter().map(|r| r.domains.len()).sum(),
    );

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&StatusReport {
                elevated,
                iface_counters,
                etw,
                etw_error,
                procs_moving_bytes: moving,
                uplink_mbps: nic_up.map(|v| v * 8.0 / 1e6),
                attributed_mbps: tcp_up * 8.0 / 1e6,
                unattributed_mbps: unattr.map(|u| u * 8.0 / 1e6),
                rules: reg.rules.len(),
                vendor_rules: reg
                    .rules
                    .iter()
                    .filter(|r| r.kind == Kind::VendorNet)
                    .count(),
                vendor_domains: vendor_domains.len(),
                meeting_floor: config::MEETING.len() + config::MEETING_PATHS.len(),
                rules_note,
                wfp,
                wfp_error,
                filters,
                hosts_path: hosts_file
                    .as_ref()
                    .map(|p| p.to_string_lossy().into_owned()),
                hosts_region: hosts_text.as_deref().is_some_and(hosts::is_ours_bytes),
                hosts_entries: sinkholed,
                hosts_backup: hosts_backup.map(|b| b.to_string_lossy().into_owned()),
                throttled,
                blocked_images: blocked,
                feeds: on_disk.iter().map(|m| m.for_report()).collect(),
                feeds_enabled,
                feeds_cached_rules: cached_rules,
                feeds_cached_endpoints: cached_endpoints,
                feeds_loaded_rules: loaded_rules,
                feeds_loaded_endpoints: loaded_endpoints,
            })?
        );
        return Ok(());
    }

    println!(
        "rules: {} ({} vendor-net, {} helper), {} vendor endpoint(s) known",
        reg.rules.len(),
        reg.rules
            .iter()
            .filter(|r| r.kind == Kind::VendorNet)
            .count(),
        reg.rules
            .iter()
            .filter(|r| r.kind != Kind::VendorNet)
            .count(),
        vendor_domains.len()
    );
    if let Some(n) = &rules_note {
        println!("  {n}");
    }
    let declared = fcfg.as_ref().map(|c| c.feeds.len()).unwrap_or(0);
    if declared > 0 || !on_disk.is_empty() {
        let state = if feeds_enabled {
            t!("已启用", "in effect")
        } else {
            t!("未启用", "not loaded")
        };
        println!("{}", t!(
            "feeds: 声明 {declared} 个地址，缓存 {cached_rules} 条规则 / {cached_endpoints} 个端点，本次载入 {loaded_rules} 条 / {loaded_endpoints} 个端点（{state}）",
            "feeds: {declared} URL(s) declared, {cached_rules} rule(s) / {cached_endpoints} endpoint(s) cached, \
             {loaded_rules} rule(s) / {loaded_endpoints} endpoint(s) loaded ({state})"
        ));
        for m in &on_disk {
            let a = m.shown();
            let age = m.shown_age();
            // A sidecar says how old the cache is; only this run's merged rows say its content is in the table.
            // `Meta::merged` read back off disk is always false — a sidecar records a fetch, not a verdict — so
            // the pairing travels through the ids the load recorded instead, the same way the panel's flag does.
            let used = feed_metas
                .iter()
                .any(|f| f.url.trim() == m.url.trim() && f.contributed(&admitted));
            let stale = if m.stale() {
                stale_note(used)
            } else {
                String::new()
            };
            println!("{}", t!("  {a}：{age}{stale}", "  {a}: {age}{stale}"));
        }
        for n in &feed_notes {
            println!("  {n}");
        }
    }
    println!(
        "never auto-actioned: {} system process name(s), {} conferencing name(s), {} install path(s)",
        config::CRITICAL.len(),
        config::MEETING.len(),
        config::MEETING_PATHS.len()
    );
    println!(
        "token: {}",
        match elevated {
            Some(true) => "elevated",
            Some(false) => "not elevated",
            None => "unknown (the token could not be read)",
        }
    );
    println!(
        "interface counters: {iface_counters}{}",
        // Elevation is the usual reason, not the only one: a filter driver bound to the adapter can
        // hide the row itself, and `Run as administrator` will not fix that.
        if iface_counters == "ok" {
            ""
        } else {
            " — elevation is the usual cause, not the only one"
        }
    );
    match etw {
        "ok" => println!(
            "etw tcp attribution: ok ({moving} processes moved bytes in 2.0s, uplink {})",
            human_mbps_opt(nic_up)
        ),
        _ => println!(
            "etw tcp attribution: unavailable — {}",
            etw_error.unwrap_or_default()
        ),
    }
    println!(
        "  attributed {} · unattributed {} — UDP/QUIC is not covered by the TCP/IP provider",
        human_rate(tcp_up),
        human_residual(unattr)
    );
    println!(
        "wfp: {}{}",
        if wfp == "ok" {
            "engine ok"
        } else {
            "unavailable"
        },
        if wfp == "ok" {
            format!(", {} active filter(s)", filters.len())
        } else {
            format!(" — {}", wfp_error.unwrap_or_default())
        }
    );
    for x in filters.iter().take(20) {
        println!("  {}  {} [{}]", x.name, x.key, x.layer);
    }
    match &hosts_file {
        Some(f) => {
            let ours = hosts_text.as_deref().is_some_and(hosts::is_ours_bytes);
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
            format!(
                " ({})",
                live.iter()
                    .map(|t| format!("{}:{}(was {})", t.pid, t.name, t.was))
                    .collect::<Vec<_>>()
                    .join(", ")
            )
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
    // Before the session opens: a negative or NaN window panics inside the sleep, and starting a
    // kernel capture and its reader thread to measure nothing is the part worth avoiding.
    let seconds = config::checked_interval(seconds)?;
    let mut s = collect::etw::start("probe", true)?;
    // A pump that cannot attach leaves the buffer empty, and a probe that then reports "0 event(s)"
    // reads like an idle machine rather than a capture that never started.
    s.pump()?;
    println!("capturing {seconds}s from the TCP/IP provider …");
    std::thread::sleep(std::time::Duration::from_secs_f64(seconds));
    let raw = collect::etw::take_raw();
    // One row per opcode, with every payload length seen: an unexpected length means the
    // layout assumed in `collect::etw` does not hold on this build, and that has to be
    // visible here rather than silently absorbed by the decoder.
    let mut by_op: HashMap<u8, (u64, BTreeSet<usize>, u64)> = HashMap::new();
    for e in &raw {
        let x = by_op.entry(e.opcode).or_default();
        x.0 += 1;
        x.1.insert(e.data.len());
        // u32 byte count at offset 4 of every data event; the only way to learn on a given
        // build which opcode is the send and which is the receive.
        if e.data.len() >= 8 {
            x.2 += u32::from_le_bytes(e.data[4..8].try_into().unwrap()) as u64;
        }
    }
    println!("{} event(s)", raw.len());
    let mut ops: Vec<u8> = by_op.keys().copied().collect();
    ops.sort();
    println!(
        "{:>6} {:>8} {:>6} {:>12}  what",
        "op", "count", "lens", "bytes"
    );
    for op in ops {
        let (c, lens, bytes) = &by_op[&op];
        let what = collect::etw::known_opcodes()
            .iter()
            .find(|(o, _)| *o == op)
            .map(|(_, w)| w.to_string())
            .unwrap_or_else(|| "UNKNOWN OPCODE — not decoded".to_string());
        println!(
            "{:>6} {:>8} {:>6} {:>12}  {}",
            op,
            c,
            lens.iter()
                .map(|l| l.to_string())
                .collect::<Vec<_>>()
                .join("/"),
            human(*bytes),
            what,
        );
    }
    let skipped = collect::etw::undecoded();
    if skipped > 0 {
        println!("{skipped} event(s) too short to decode");
    }
    for e in raw.iter().take(dump) {
        // The decoded line is the point of the dump: it shows whether the peer really is the
        // peer, which is the one thing a wrong field order gets silently backwards.
        let line = match collect::etw::explain(e.opcode, &e.data) {
            Some(f) => match (f.remote, f.local) {
                (Some(r), Some(l)) => format!(
                    "pid {} {:>8}  {}:{} -> {}:{}",
                    f.pid,
                    human(f.bytes),
                    l,
                    f.local_port,
                    r,
                    f.remote_port
                ),
                _ => format!("pid {} {}", f.pid, human(f.bytes)),
            },
            None => format!("not decoded (header pid {})", e.pid),
        };
        println!("  op={:<3} {}", e.opcode, line);
        println!("           {}", hex(&e.data));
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

#[cfg(test)]
mod tests {
    use super::{
        age_of_secs, blockable_config, keep_match, name_instance_stands, names_addr, pinnable,
        power_override_names, power_override_reaches, rank_target, recorded_pins, recovery_hint,
        release_rows, same_endpoint, split_pins, stale_note, status_registry, throttle_floor,
        throttle_row_owed,
    };
    use crate::collect::sampler::ProcStat;
    use crate::config;
    use crate::enforce::throttle::Target;
    use crate::guard;
    use std::net::IpAddr;

    fn a(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    /// `unblock --ip` lists what is still installed on an address. A label test that answers for
    /// `1.2.3.44` when asked about `1.2.3.4` reports a rule as still dropping traffic after it was
    /// deleted, and missing the bracketed spelling would do the same in reverse.
    #[test]
    fn filter_labels_name_one_address() {
        let v = a("1.2.3.4");
        assert!(names_addr(
            "pcdn-guard: block remote [1.2.3.4] any-proto",
            v
        ));
        assert!(names_addr("pcdn-guard: block remote [1.2.3.4]:5678 tcp", v));
        assert!(names_addr("pcdn-guard: block remote 1.2.3.4", v));
        assert!(!names_addr(
            "pcdn-guard: block remote [1.2.3.44] any-proto",
            v
        ));
        assert!(!names_addr("pcdn-guard: block remote 1.2.3.44:5678", v));
        assert!(!names_addr("pcdn-guard: block app node.exe", v));
        // An IPv6 label carries colons of its own; the closing bracket is still the boundary.
        let v6 = a("2001:db8::1");
        assert!(names_addr(
            "pcdn-guard: block remote [2001:db8::1] any-proto",
            v6
        ));
        assert!(!names_addr(
            "pcdn-guard: block remote [2001:db8::11] any-proto",
            v6
        ));
    }

    /// A TUN proxy in fake-IP mode answers every name from 198.18.0.0/15, and that address belongs
    /// to the next hostname the pool recycles onto: pinning it blocks a tenant we never named.
    #[test]
    fn fake_ip_answers_are_not_pinned() {
        assert!(!pinnable(a("198.18.0.7")));
        assert!(!pinnable(a("198.19.255.1")));
        assert!(!pinnable(a("100.64.0.9")));
        assert!(!pinnable(a("127.0.0.1")));
        assert!(pinnable(a("100.128.0.1")));
        assert!(pinnable(a("203.0.113.7")));
        assert!(pinnable(a("2001:db8::1")));
        assert!(!pinnable(a("::1")));
    }

    /// One window matching `target` as a substring of an unrelated process must not replace the
    /// exact process an earlier window named: `explain` would then print evidence for somebody
    /// else. Equal ranks go to the newer window, which is the fresher measurement.
    #[test]
    fn the_strongest_explain_match_is_kept() {
        let mut held: Option<u8> = None;
        for r in [1u8, 3, 2, 1] {
            if keep_match(r, held) {
                held = Some(r);
            }
        }
        assert_eq!(held, Some(3));

        let mut winner = 0u32;
        held = None;
        for (i, r) in [(1u32, 2u8), (2, 2), (3, 1)] {
            if keep_match(r, held) {
                held = Some(r);
                winner = i;
            }
        }
        assert_eq!((held, winner), (Some(2), 2));

        // The ranks the windows are scored with, in the order `explain` reads them.
        let p = ProcStat {
            pid: 3,
            name: "python3.exe".into(),
            ..Default::default()
        };
        assert_eq!(rank_target(&p, "3"), 3);
        assert_eq!(rank_target(&p, "python3.exe"), 2);
        assert_eq!(rank_target(&p, "python"), 1);
        assert_eq!(rank_target(&p, "vlc"), 0);
    }

    /// A config that exists but will not load says nothing about which names the operator exempted.
    /// Falling back to the built-in allow list there would let `block` sinkhole the one process the
    /// file protects, so the load error has to stop the command instead.
    #[test]
    fn an_unloadable_config_does_not_discard_the_exemptions() {
        let dir = std::env::temp_dir().join(format!("pcdn-guard-block-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let good = dir.join("good.json");
        std::fs::write(&good, r#"{"allow":["meeting-helper.exe"]}"#).unwrap();
        let cfg = blockable_config(Some(good)).unwrap();
        assert!(!cfg.may_act("meeting-helper.exe", "D:\\apps\\meeting-helper.exe"));
        assert!(cfg.may_act("node.exe", "D:\\apps\\node.exe"));

        // No file is the one case defaults stand for.
        assert!(blockable_config(Some(dir.join("absent.json"))).is_ok());
        assert!(blockable_config(None).is_ok());

        // A window the file states badly is not a config that will not load: `--interval` repairs it
        // on the command line, and its exemptions still have to be honoured. Malformed JSON is the
        // case that says nothing, and that is the one this command may not answer with defaults.
        let broken = dir.join("broken.json");
        std::fs::write(&broken, r#"{"allow": ["meeting-helper.exe""#).unwrap();
        let e = blockable_config(Some(broken)).unwrap_err();
        assert!(e.to_string().contains("broken.json"), "{e}");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A pin is the promise that `unblock --domain` can find the filter again. An address the engine
    /// refused has no filter to find, and recording it would report a block that was never installed.
    #[test]
    fn only_addresses_that_landed_are_pinned() {
        let addrs = vec![a("203.0.113.1"), a("203.0.113.2"), a("203.0.113.3")];
        let pin = |ip: &str| guard::Pin {
            domain: "cdn.example".into(),
            ip: ip.into(),
            port: Some(443),
            proto: Some(6),
            claim: 0,
        };
        assert_eq!(
            recorded_pins("cdn.example", &addrs, &[0, 4, 2], Some(443), Some(6)),
            vec![pin("203.0.113.2"), pin("203.0.113.3")]
        );
        assert!(recorded_pins("cdn.example", &addrs, &[0, 0, 0], None, None).is_empty());
        // One filter over the layers is still an installed rule, and a `landed` list that runs out
        // cannot invent a pin for an address that was never tried.
        assert_eq!(
            recorded_pins("cdn.example", &addrs, &[1, 0, 0], None, None).len(),
            1
        );
    }

    /// `block --image` folds the path before it keys a filter, and `unblock --image` has to fold the
    /// same way or the two commands name different rules: the identity is derived from the text, so a
    /// path typed with a `..` or a trailing dot removes nothing and prints "no block installed" over a
    /// filter that is still cutting traffic. This is the one file a test can point both commands at.
    #[test]
    fn both_commands_key_on_the_folded_image() {
        let exe = std::env::current_exe().expect("the test binary knows where it is");
        let direct = config::resolved_image(&exe.to_string_lossy()).unwrap();
        let dir = exe.parent().unwrap();
        let name = exe.file_name().unwrap().to_string_lossy().into_owned();

        let dotted = format!(r"{}\{}.", dir.display(), name);
        assert_eq!(
            config::resolved_image(&dotted).unwrap(),
            direct,
            "a trailing dot is stripped from the name the classifier reports"
        );
        let detour = format!(
            r"{}\..\{}\{}",
            dir.display(),
            dir.file_name().unwrap().to_string_lossy(),
            name
        );
        assert_eq!(
            config::resolved_image(&detour).unwrap(),
            direct,
            "a `..` in the middle of the path is the same file"
        );
        assert_eq!(
            config::resolved_image(&direct).unwrap(),
            direct,
            "the identity both commands store is this fold, so it must be its own fixed point"
        );
    }

    fn tgt(pid: u32, priority: u32) -> Target {
        Target {
            pid,
            created: 1,
            priority,
            power: false,
            claim: 0,
        }
    }

    fn inst(pid: u32, created: u64, priority: u32) -> Target {
        Target {
            pid,
            created,
            priority,
            power: false,
            claim: 0,
        }
    }

    /// The release sweep owns only the rows it acted on. Another shell can commit a throttle record
    /// between the snapshot and this write, and pruning on the stale list (or deleting the file)
    /// would throw away an undo this command never attempted.
    #[test]
    fn a_release_prunes_only_the_rows_it_finished() {
        let snap = [tgt(10, 0x20), tgt(11, 0x20)];
        let failed = [tgt(11, 0x20)];
        assert!(!throttle_row_owed(&tgt(10, 0x20), &snap, &failed));
        assert!(throttle_row_owed(&tgt(11, 0x20), &snap, &failed));
        // Committed after the snapshot: never touched here, so never ours to drop.
        assert!(throttle_row_owed(&tgt(12, 0x40), &snap, &failed));
        // Same pid restated in between: the newer record is the one a later release has to honour.
        assert!(throttle_row_owed(&tgt(10, 0x40), &snap, &failed));
        // One number, two instances, and only one of them failed. A blind row (no saved class, the
        // shape a journaled-but-never-applied record has) whose power throttle did get cleared is
        // finished work. Keeping it because a sibling row of the same pid is owed is how
        // `throttle --off` reported a release and then re-refused the same row on every later run.
        let blind = inst(20, 500, 0);
        let stuck = inst(20, 900, 0x20);
        let one_failed = [stuck];
        let cleared = [blind];
        assert!(
            !throttle_row_owed(&blind, &cleared, &one_failed),
            "a row whose own release succeeded must not be kept by its sibling's failure"
        );
        assert!(throttle_row_owed(&stuck, &cleared, &one_failed));
    }

    /// `--force-power` clears a power request only from a process it can show is free of IDLE, so every
    /// note that names the flag has to be gated by the same reading the command applies. The shape that
    /// used to slip through: a row that journaled an *already idling* process, whose saved class is IDLE
    /// and reads back as IDLE — "the class is provably back" and yet the override refuses it, so the
    /// operator runs a command whose only answer is that nothing was written.
    #[test]
    fn the_power_override_is_only_named_for_a_process_it_would_accept() {
        use crate::enforce::throttle::IDLE_CLASS;
        // NORMAL_PRIORITY_CLASS, and not a number that happens to be one: the first draft of this
        // test used 0x40 and passed the two negative assertions by comparing IDLE with itself.
        let normal = 0x0000_0020;
        assert_ne!(normal, IDLE_CLASS);
        assert!(power_override_reaches(Some(normal)));
        assert!(
            !power_override_reaches(Some(IDLE_CLASS)),
            "a process still at IDLE was offered the override"
        );
        assert!(
            !power_override_reaches(None),
            "a class that cannot be read was vouched for"
        );
        assert!(power_override_names(normal, Some(normal)));
        assert!(
            !power_override_names(IDLE_CLASS, Some(IDLE_CLASS)),
            "a row that saved IDLE was pointed at the flag"
        );
        assert!(
            !power_override_names(normal, Some(IDLE_CLASS)),
            "a class still on the process is a hand restore, not a hint clear"
        );
        assert!(
            !power_override_names(normal, None),
            "an unreadable class proves nothing about either lever"
        );
    }

    /// The floor `block --image` holds is this command's floor too: `--name svchost` is a fan-out
    /// over every service host on the machine, and a meeting client idled by hand is a call nobody
    /// can finish. An ordinary node client stays writable, and a number the table does not carry is
    /// judged on the path it answers to rather than waved through.
    #[test]
    fn a_hand_written_throttle_answers_to_the_same_policy_as_block() {
        let cfg = config::Config::default();
        let mut table = std::collections::HashMap::new();
        for (pid, name, image) in [
            (10u32, "svchost.exe", r"C:\Windows\System32\svchost.exe"),
            (
                11,
                "wemeetapp.exe",
                r"C:\Program Files\WeMeet\wemeetapp.exe",
            ),
            (12, "pcdn-node.exe", r"C:\Apps\pcdn\pcdn-node.exe"),
        ] {
            table.insert(
                pid,
                crate::collect::procs::ProcInfo {
                    pid,
                    name: name.to_string(),
                    image: image.to_string(),
                    created: 1,
                },
            );
        }
        assert_eq!(
            throttle_floor(&cfg, &table, 10, 1),
            Some(("system process", "svchost.exe".into()))
        );
        assert_eq!(
            throttle_floor(&cfg, &table, 11, 1),
            Some(("conferencing", "wemeetapp.exe".into()))
        );
        assert_eq!(throttle_floor(&cfg, &table, 12, 1), None);
        assert_eq!(throttle_floor(&cfg, &table, u32::MAX, 0), None);
        // Reuse with the live name readable: the process on the handle decides. Judging the floor off
        // the table here would refuse a write for a program that is not running any more — or, worse,
        // let a stranger that took the number through when the dead row named nothing.
        let me = std::process::id();
        table.insert(
            me,
            crate::collect::procs::ProcInfo {
                pid: me,
                name: "svchost.exe".to_string(),
                image: r"C:\Windows\System32\svchost.exe".to_string(),
                created: 1,
            },
        );
        assert_eq!(throttle_floor(&cfg, &table, me, 7), None);
        // A stamped instance whose image will not read back has no name to match at all: `<pid N>`
        // clears every path rule, so the floor would drop silently for a conferencing helper that
        // refuses the query. The identity the table recorded for that number is the only one left, and
        // honouring it can only ever refuse a write. For a number with nothing behind it the write is
        // stopped by its own stamp check, so the extra refusal costs nothing.
        table.insert(
            999_999,
            crate::collect::procs::ProcInfo {
                pid: 999_999,
                name: "svchost.exe".to_string(),
                image: r"C:\Windows\System32\svchost.exe".to_string(),
                created: 1,
            },
        );
        assert_eq!(
            throttle_floor(&cfg, &table, 999_999, 7),
            Some(("system process", "svchost.exe".into()))
        );
        // A number whose instance cannot be stamped is not evidence that the row is stale either, and
        // the protective answer is the table's.
        assert_eq!(
            throttle_floor(&cfg, &table, 999_999, 0),
            Some(("system process", "svchost.exe".into()))
        );
        // A live instance with a name and no path: the basename clears every list, and the directory
        // floors are the half of the policy an empty image cannot answer — so this is refused, not
        // waved through, even though nothing about `helper.exe` is on the protected-name list.
        table.insert(
            999_998,
            crate::collect::procs::ProcInfo {
                pid: 999_998,
                name: "helper.exe".to_string(),
                image: String::new(),
                created: 1,
            },
        );
        assert_eq!(
            throttle_floor(&cfg, &table, 999_998, 7),
            Some(("image path unreadable", "helper.exe".into())),
            "an unnameable process was judged unprotected because its path could not be read"
        );
        // The same row under a number nobody can stamp: the write stops it for that reason alone, and
        // this floor says nothing about a process it cannot place.
        assert_eq!(throttle_floor(&cfg, &table, 999_998, 0), None);
    }

    /// A name selects processes, not the numbers they happened to hold. When the instance the name
    /// matched has exited and something else stands on that pid, the throttle the operator asked for
    /// belongs to nobody: the write would idle a program no name was given for. The same answer goes the
    /// other way round — a selection that could not be stamped has no identity to check a later reading
    /// against, and accepting one would idle whatever replaced a process the name never answered for.
    /// Only a number that cannot be stamped *now* passes, because the write refuses an unstamped
    /// instance on its own grounds, which names the real reason for the refusal.
    #[test]
    fn a_name_answers_for_the_process_it_matched() {
        assert!(name_instance_stands(7, 7));
        assert!(!name_instance_stands(7, 8));
        assert!(name_instance_stands(7, 0));
        assert!(!name_instance_stands(0, 9));
        assert!(!name_instance_stands(0, 0));
    }

    /// One number, two instances: the ledger keeps a row per throttled process, so a pid that was
    /// reused holds the expired instance's row next to the live one. A sweep that finished both has
    /// to prune both. Deciding with "the first row for this pid" compared the live row against the
    /// dead one's bytes, so the restored row stayed on the ledger and the command exited nonzero
    /// while telling the operator the pid was released.
    #[test]
    fn a_reused_pid_prunes_every_instance_it_released() {
        let expired = inst(20, 500, 0x20);
        let current = inst(20, 900, 0x20);
        let done = [expired, current];
        assert!(
            !throttle_row_owed(&expired, &done, &[]),
            "the instance the sweep finished stayed on the ledger"
        );
        assert!(
            !throttle_row_owed(&current, &done, &[]),
            "a second instance of one pid was judged against the first row found for it"
        );
        // Only the live one came back: the other row still owes its release.
        assert!(throttle_row_owed(&current, &[expired], &[]));
    }

    /// Equality of contents is not equality of acts. A second `throttle` can read the class this sweep
    /// restored, apply IDLE again, and save a record whose every field matches the row just released:
    /// same pid, same stamp, same original class, same power flag. Matched on bytes that new throttle
    /// looks like finished work and its only undo is deleted, leaving the process soft-limited with
    /// nothing to release it from. The claim tells the two applications apart.
    #[test]
    fn an_identical_newer_record_is_not_the_row_this_sweep_released() {
        let ours = Target {
            claim: 0xA,
            ..inst(20, 900, 0x20)
        };
        let reinstalled = Target { claim: 0xB, ..ours };
        assert!(
            throttle_row_owed(&reinstalled, std::slice::from_ref(&ours), &[]),
            "a throttle applied after this sweep read lost its undo record"
        );
        assert!(
            throttle_row_owed(&ours, std::slice::from_ref(&reinstalled), &[]),
            "a release spent a row that belongs to another application"
        );
        // Its own release still accounts for it.
        assert!(!throttle_row_owed(&ours, std::slice::from_ref(&ours), &[]));
        // A row nobody stamped has no claim to compare, and falls back to its bytes.
        let legacy = inst(20, 900, 0x20);
        assert!(!throttle_row_owed(
            &legacy,
            std::slice::from_ref(&legacy),
            &[]
        ));
        assert!(throttle_row_owed(&legacy, std::slice::from_ref(&ours), &[]));
    }

    /// One number, two instances: `--off` is written against every row the ledger holds for it. Reading
    /// only the first reported `released 1/1` with exit 0 while the process standing on the pid stayed
    /// soft-limited, and the row that said so was left behind.
    #[test]
    fn every_row_of_a_reused_pid_is_handed_to_the_release() {
        let expired = inst(20, 500, 0x20);
        let live = inst(20, 900, 0x40);
        let stranger = inst(21, 500, 0x20);
        let (rows, recorded_row) = release_rows(&[expired, live, stranger], 20, 1234);
        assert!(recorded_row, "rows that exist are reported as invented");
        assert_eq!(rows, vec![expired, live], "the release skipped an instance");
        assert!(
            !rows.iter().any(|r| r.pid == 21),
            "another pid joined the sweep"
        );
        // Nothing recorded: the row carries no class, so `release_all` refuses to invent one, and the
        // stamp read at this moment is what the refusal is reported against.
        let (blind, recorded_row) = release_rows(&[stranger], 4242, 1234);
        assert!(
            !recorded_row,
            "a pid nobody claimed is handed back as a recorded row"
        );
        assert_eq!(blind.len(), 1);
        assert_eq!(
            (blind[0].pid, blind[0].created, blind[0].priority),
            (4242, 1234, 0)
        );
        // The age is what the override prints so a recycled pid is visible; its shape is the part a
        // test can pin, since the value itself moves with the clock.
        assert_eq!(age_of_secs(0), "0s");
        assert_eq!(age_of_secs(59), "59s");
        assert_eq!(age_of_secs(65), "1m 5s");
        assert_eq!(age_of_secs(3_725), "1h 02m");
    }

    /// `--port` narrows the lift and a shared endpoint belongs to the other blocked name. Both stay
    /// in the record, because their filters are still installed and this command is not the way
    /// back for them.
    #[test]
    fn shared_and_unnamed_port_pins_are_left_in_place() {
        let pin = |ip: &str, port: Option<u16>, proto: Option<u8>| guard::Pin {
            domain: "a.example".into(),
            ip: ip.into(),
            port,
            proto,
            claim: 0,
        };
        let mine = vec![
            pin("203.0.113.1", Some(443), Some(6)),
            pin("203.0.113.2", Some(80), Some(6)),
            pin("203.0.113.3", None, None),
        ];
        // b.example was blocked on the same any-protocol endpoint.
        let shared = vec![pin("203.0.113.3", None, None)];
        let lift = split_pins(&mine, &shared, None);
        assert_eq!(lift, vec![mine[0].clone(), mine[1].clone()]);

        let lift = split_pins(&mine, &shared, Some(443));
        assert_eq!(lift, vec![mine[0].clone()]);

        // An any-protocol rule and a TCP rule on one pair are two filters, so one domain's pin does
        // not make the other's shared.
        assert!(!same_endpoint(
            &pin("203.0.113.4", Some(443), Some(6)),
            &pin("203.0.113.4", Some(443), None)
        ));
        assert!(same_endpoint(
            &pin("203.0.113.4", Some(443), Some(6)),
            &pin("203.0.113.4", Some(443), Some(6))
        ));
    }

    /// When the ledger refused the record and a rollback failed too, the class the pid came from is
    /// the operator's only way back. The flag value is printed beside the name because `pri_name`
    /// has no arm for every class the OS can return.
    #[test]
    fn a_lost_record_names_the_class_to_restore() {
        assert_eq!(
            recovery_hint(&Target {
                pid: 7,
                created: 1,
                priority: 0x4000,
                power: true,
                claim: 0,
            }),
            "pid 7 was BELOW_NORMAL (0x4000)"
        );
        assert_eq!(recovery_hint(&tgt(9, 0x1234)), "pid 9 was other (0x1234)");
    }

    /// A cached list this run put no rows of into the table is stale and nothing more. The strong phrase
    /// belongs to a merge: beside a run that loaded nothing it contradicts the line above it, and beside a
    /// list whose every row lost to a local rule it reports content as in force that no verdict ever saw.
    #[test]
    fn a_stale_feed_names_its_age_before_it_names_a_merge() {
        let said = |used| crate::i18n::with_lang(crate::i18n::Lang::En, || stale_note(used));
        let (used, idle) = (said(true), said(false));
        assert!(
            used.contains("stale, last content still used"),
            "a merged list did not say so: {used}"
        );
        assert!(
            idle.contains("stale"),
            "an unmerged list lost its age: {idle}"
        );
        assert!(
            !idle.contains("still used"),
            "a list this run did not merge claimed its content was in force: {idle}"
        );
        let zh = crate::i18n::with_lang(crate::i18n::Lang::Zh, || stale_note(false));
        assert!(
            !zh.contains("仍按上次内容"),
            "the Chinese line made the same claim the English one refused: {zh}"
        );
    }

    /// `status` has to count the table a run uses, and a run uses `cfg.rules`. Building the report's registry
    /// from the command-line flag alone left the configured file out, so a feed row answering to an id the
    /// operator's own file holds was counted as loaded — and the per-list line called that list in effect while
    /// the engine dropped the row and cut nothing for its endpoints.
    #[test]
    fn status_counts_the_table_a_run_would_use() {
        let dir = std::env::temp_dir().join(format!("pcdn-guard-statusreg-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).unwrap();
        let row = |id: &str| -> crate::rules::Rule {
            serde_json::from_str(&format!(
                r#"{{"id":"{id}","family":"Feed","kind":"node-client","exe":["theirs.exe"],
                    "domains":["feed.example"],"tier":"observe","conf":"verified","weight":1,"note":"f"}}"#
            ))
            .unwrap()
        };
        let base = crate::rules::Registry::builtin().rules.len();
        let mut cfg = config::Config::default();
        let (plain, note) = status_registry(None, Some(&cfg), None);
        assert_eq!(
            plain.rules.len(),
            base,
            "a config naming no file grew the table"
        );
        assert!(
            note.is_none(),
            "nothing failed and a note appeared: {note:?}"
        );
        let file = dir.join("local.json");
        std::fs::write(
            &file,
            r#"[{"id":"zz-status-local","family":"Local","kind":"node-client","exe":["mine.exe"],
                 "tier":"observe","conf":"verified","weight":1,"note":"mine"}]"#,
        )
        .unwrap();
        cfg.rules = Some(file.to_string_lossy().into_owned());
        let (reg, note) = status_registry(None, Some(&cfg), None);
        assert!(
            note.is_none(),
            "a readable rules file was reported as broken"
        );
        assert_eq!(
            reg.rules.len(),
            base + 1,
            "status counted the built-ins while its config named a local table"
        );
        assert!(
            reg.admits(&[row("zz-status-local")]).is_empty(),
            "a feed row a local rule already holds was counted as loaded"
        );
        assert_eq!(
            reg.admits(&[row("zz-status-new")]).len(),
            1,
            "the configured table dropped a row it had no reason to drop"
        );
        // An explicit flag still wins over the config, which is what every acting command does.
        let flag = dir.join("flag.json");
        std::fs::write(&flag, "[]").unwrap();
        let (over, note) = status_registry(Some(flag), Some(&cfg), None);
        assert!(
            note.is_none(),
            "an explicit empty table was called unusable"
        );
        assert_eq!(
            over.rules.len(),
            base,
            "the configured file overrode the --rules the operator named"
        );
        // A configured file that cannot be read is the engine's failure, so built-in counts have to say so.
        cfg.rules = Some(dir.to_string_lossy().into_owned());
        let (gone, _) = status_registry(None, Some(&cfg), None);
        assert_eq!(gone.rules.len(), base);
        let en = crate::i18n::with_lang(crate::i18n::Lang::En, || {
            status_registry(None, Some(&cfg), None)
                .1
                .expect("an unreadable rules file left the report silent")
        });
        assert!(
            en.contains("not the table this run would use"),
            "the fallback was reported as the table: {en}"
        );
        assert!(
            !en.contains("local.json"),
            "the note printed a path it did not need: {en}"
        );
        let zh = crate::i18n::with_lang(crate::i18n::Lang::Zh, || {
            status_registry(None, Some(&cfg), None)
                .1
                .expect("the Chinese note was missing")
        });
        assert!(zh.contains("内置规则表"), "{zh}");
        // A config that will not load is a table the run could not have built either, and the report says so.
        let broken = "the config file C:\\x\\config.json is not usable (a comma went missing)";
        let en = crate::i18n::with_lang(crate::i18n::Lang::En, || {
            status_registry(None, None, Some(broken))
                .1
                .expect("a broken config left the report silent")
        });
        assert!(
            en.contains("a comma went missing"),
            "the note lost the reason: {en}"
        );
        assert!(
            en.contains("not the table this run would use"),
            "built-in counts after a broken config were reported as the run's: {en}"
        );
        let zh = crate::i18n::with_lang(crate::i18n::Lang::Zh, || {
            status_registry(None, None, Some("配置文件不可用"))
                .1
                .expect("the Chinese note was missing")
        });
        assert!(zh.contains("内置规则表"), "{zh}");
        // A table the operator named with their own command line is a table, config or no config.
        let (kept, note) = status_registry(Some(file), None, Some(broken));
        assert!(
            note.is_none(),
            "an explicit --rules table was called into question: {note:?}"
        );
        assert_eq!(kept.rules.len(), base + 1);
        // No config file is not a failure, and must not read as one.
        let (absent, note) = status_registry(None, None, None);
        assert_eq!(absent.rules.len(), base);
        assert!(
            note.is_none(),
            "an absent config produced a warning: {note:?}"
        );
        std::fs::remove_dir_all(&dir).ok();
    }
}
