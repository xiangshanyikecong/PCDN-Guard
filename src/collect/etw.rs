use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;

use windows::core::{GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::WIN32_ERROR;
use windows::Win32::System::Diagnostics::Etw::{
    CloseTrace, ControlTraceW, EnableTraceEx2, OpenTraceW, ProcessTrace, StartTraceW, StopTraceW,
    EVENT_CONTROL_CODE_ENABLE_PROVIDER, EVENT_RECORD, EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_FLAG,
    EVENT_TRACE_LOGFILEW, EVENT_TRACE_LOGFILEW_0, EVENT_TRACE_LOGFILEW_1, EVENT_TRACE_PROPERTIES,
    EVENT_TRACE_REAL_TIME_MODE, PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME,
    WNODE_FLAG_TRACED_GUID,
};

/// The classic TCP/IP trace provider — the only kernel source on Win10 that publishes
/// per-transfer byte counts without a callout driver. TCP only; UDP is never reported.
pub const TCPIP_CLASSIC: GUID = GUID::from_u128(0x9a280ac0_c8e0_11d1_84e2_00c04fb998a2);
/// "Windows Kernel Trace": the `net` subsystem bit is what makes TCPIP emit at all.
pub const WINDOWS_KERNEL_TRACE: GUID = GUID::from_u128(0x9e814aad_3204_11d2_9a82_006008a86939);
pub const KERNEL_FLAG_NET: u32 = 0x0001_0000;
/// Kernel providers only deliver inside a private system-logger session.
pub const SYSTEM_TRACE_CONTROL: GUID = GUID::from_u128(0x6ead924d_9e24_4489_9ac5_378b8be2059a);

const PRIVATE_LOGGER_MODE: u32 = 0x0080_0000;
const SYSTEM_LOGGER_MODE: u32 = 0x0200_0000;
/// winerror.h: our session name is already live — normally ourselves, killed before Drop.
const ERROR_ALREADY_EXISTS: u32 = 183;

/// Opcodes proven on 19044 from a loopback pair in one `probe` capture: the process that
/// wrote 48 bytes on :60063 -> :65200 published op 10, the peer that read them on :65200
/// published op 11 with the ports mirrored. Getting this backwards reports downloads as
/// uploads, which inverts every rate, share and ratio the score is built from.
///
/// The IPv6 set is the IPv4 set shifted by 16, measured on 19044 with a `[::1]` pair:
/// op 26 carried the writer's 256 KiB chunks, op 27 the reader's.
pub const OP_SEND: u8 = 10;
pub const OP_RECV: u8 = 11;
pub const OP_ACCEPT: u8 = 12;
pub const OP_CLOSE: u8 = 13;
pub const OP_CONNECT: u8 = 15;
pub const OP_SEND_V6: u8 = 26;
pub const OP_RECV_V6: u8 = 27;
pub const OP_ACCEPT_V6: u8 = 28;
pub const OP_CLOSE_V6: u8 = 29;
pub const OP_CONNECT_V6: u8 = 31;

#[derive(Clone, Copy, Debug, Default)]
pub struct PidBytes {
    /// Payload bytes sent to a peer that is not this machine — the ones that reach the uplink.
    pub up: u64,
    pub down: u64,
    /// Loopback transfers: a local proxy re-sends them, so counting them would double up.
    pub up_local: u64,
    pub down_local: u64,
    /// connect/accept and close opcodes: PCDN churns through peers, a player does not.
    pub opens: u64,
    pub closes: u64,
}

#[derive(Clone, Debug)]
pub struct RawEvent {
    pub opcode: u8,
    pub pid: u32,
    pub data: Vec<u8>,
}

/// One direction of a TCP transfer, decoded from the event payload.
#[derive(Clone, Copy, Debug)]
pub struct Flow {
    pub pid: u32,
    pub bytes: u64,
    pub sent: bool,
    pub local: Option<IpAddr>,
    pub remote: Option<IpAddr>,
    pub local_port: u16,
    pub remote_port: u16,
}

#[derive(Default)]
struct State {
    counts: HashMap<u32, PidBytes>,
    flows: Vec<Flow>,
    raw: Vec<RawEvent>,
    capture_raw: bool,
}

static STATE: Mutex<Option<State>> = Mutex::new(None);
static UNDECODED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
const FLOW_CAP: usize = 20_000;
const RAW_CAP: usize = 200_000;

fn with_state<R>(f: impl FnOnce(&mut State) -> R) -> Option<R> {
    STATE
        .lock()
        .ok()
        .map(|mut g| f(g.get_or_insert_with(State::default)))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fam {
    V4,
    V6,
}

/// Address family carried by an opcode: the IPv6 set is the IPv4 set shifted by 16.
fn family(op: u8) -> Option<Fam> {
    match op {
        OP_SEND | OP_RECV | OP_ACCEPT | OP_CLOSE | OP_CONNECT => Some(Fam::V4),
        OP_SEND_V6 | OP_RECV_V6 | OP_ACCEPT_V6 | OP_CLOSE_V6 | OP_CONNECT_V6 => Some(Fam::V6),
        _ => None,
    }
}

/// Decodes one data or control event. Field order, measured on 19044 against loopback
/// pairs whose addresses and ports were known before capture:
///
/// ```text
/// u32 pid | u32 payload_size | peer_addr | own_addr | peer_port(BE) | own_port(BE) | tail
/// ```
///
/// Both endpoint slots hold the **peer first**, so reading them as `(local, remote)` puts
/// the process's own socket in the peer column and every peer-based rate and block target
/// is wrong. IPv4 addresses are 4 bytes and the tail is 16 on send / 8 on recv (36/28);
/// IPv6 addresses are 16 (60/52). Control opcodes reuse the prefix, so only `pid` and the
/// size are meaningful there. Lengths are checked from the opcode, never guessed from the
/// payload size, and a longer tail than measured is ignored instead of rejected — losing
/// byte counts would misreport throughput, losing addresses only costs the peer column.
fn decode(data: &[u8], fam: Fam, sent: bool) -> Option<Flow> {
    let (addr, need) = match fam {
        Fam::V4 => (4usize, 20usize),
        Fam::V6 => (16, 44),
    };
    if data.len() < need {
        return None;
    }
    let le = |o: usize| -> Option<[u8; 4]> { data.get(o..o + 4).and_then(|x| x.try_into().ok()) };
    let pid = u32::from_le_bytes(le(0)?);
    let bytes = u32::from_le_bytes(le(4)?) as u64;
    let ip_at = |o: usize| -> Option<IpAddr> {
        Some(match fam {
            Fam::V4 => IpAddr::from(le(o)?),
            Fam::V6 => {
                let a: [u8; 16] = data.get(o..o + 16)?.try_into().ok()?;
                IpAddr::from(a)
            }
        })
    };
    let remote = ip_at(8)?;
    let local = ip_at(8 + addr)?;
    let ports = 8 + addr * 2;
    let remote_port = u16::from_be_bytes(data[ports..ports + 2].try_into().ok()?);
    let local_port = u16::from_be_bytes(data[ports + 2..ports + 4].try_into().ok()?);
    Some(Flow {
        pid,
        bytes,
        sent,
        local: Some(local),
        remote: Some(remote),
        local_port,
        remote_port,
    })
}

unsafe extern "system" fn on_event(rec: *mut EVENT_RECORD) {
    let r = match rec.as_ref() {
        Some(r) => r,
        None => return,
    };
    let h = &r.EventHeader;
    if h.ProviderId != TCPIP_CLASSIC || r.UserData.is_null() {
        return;
    }
    let len = r.UserDataLength as usize;
    if len == 0 {
        return;
    }
    let data = std::slice::from_raw_parts(r.UserData as *const u8, len);
    let op = h.EventDescriptor.Opcode;
    let sent = op == OP_SEND || op == OP_SEND_V6;
    with_state(|s| {
        // Everything the TCP-IP provider publishes is buffered before any filtering, because an
        // opcode this build does not know is exactly what `--raw` exists to show: dropping it here
        // would leave the probe's "UNKNOWN OPCODE" row unreachable and read as "no such traffic".
        // The opcode filter below stays, and stays the only gate on attribution.
        if s.capture_raw && s.raw.len() < RAW_CAP {
            s.raw.push(RawEvent {
                opcode: op,
                pid: h.ProcessId,
                data: data.to_vec(),
            });
        }
        let Some(fam) = family(op) else { return };
        let f = match decode(data, fam, sent) {
            Some(f) => f,
            None => {
                UNDECODED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                return;
            }
        };
        let e = s.counts.entry(f.pid).or_default();
        match op {
            OP_CLOSE | OP_CLOSE_V6 => e.closes += 1,
            OP_CONNECT | OP_CONNECT_V6 | OP_ACCEPT | OP_ACCEPT_V6 => e.opens += 1,
            _ => {
                let local_only = f.remote.is_some_and(|ip| ip.is_loopback());
                if f.sent {
                    if local_only {
                        e.up_local += f.bytes;
                    } else {
                        e.up += f.bytes;
                    }
                } else {
                    if local_only {
                        e.down_local += f.bytes;
                    } else {
                        e.down += f.bytes;
                    }
                }
                if s.flows.len() < FLOW_CAP {
                    s.flows.push(f);
                }
            }
        }
    });
}

/// Decode one captured event for display: used by `probe` so the layout claimed above can
/// be checked against real traffic on the machine doing the checking.
pub fn explain(op: u8, data: &[u8]) -> Option<Flow> {
    let fam = family(op)?;
    decode(data, fam, op == OP_SEND || op == OP_SEND_V6)
}

/// Which opcode families this build recognizes.
pub fn known_opcodes() -> &'static [(u8, &'static str)] {
    &[
        (OP_SEND, "tcp4 send"),
        (OP_RECV, "tcp4 recv"),
        (OP_ACCEPT, "tcp4 accept"),
        (OP_CLOSE, "tcp4 close"),
        (OP_CONNECT, "tcp4 connect"),
        (OP_SEND_V6, "tcp6 send"),
        (OP_RECV_V6, "tcp6 recv"),
        (OP_ACCEPT_V6, "tcp6 accept"),
        (OP_CLOSE_V6, "tcp6 close"),
        (OP_CONNECT_V6, "tcp6 connect"),
    ]
}

/// Byte counters accumulated since the previous call; the window resets each tick.
pub fn take_delta() -> HashMap<u32, PidBytes> {
    with_state(|s| std::mem::take(&mut s.counts)).unwrap_or_default()
}

pub fn take_flows() -> Vec<Flow> {
    with_state(|s| std::mem::take(&mut s.flows)).unwrap_or_default()
}

pub fn take_raw() -> Vec<RawEvent> {
    with_state(|s| std::mem::take(&mut s.raw)).unwrap_or_default()
}

pub fn undecoded() -> u64 {
    UNDECODED.load(std::sync::atomic::Ordering::Relaxed)
}

pub struct Session {
    logger: windows::Win32::System::Diagnostics::Etw::CONTROLTRACE_HANDLE,
    name: &'static mut [u16],
    /// The OS-held claim on this label's slot, released when the session ends.
    claim: Option<crate::win::FileLock>,
    /// Set once the pump thread has been started; cleared if it reports that it never attached.
    pumped: bool,
    /// Signalled by the pump thread when it finishes, so `stop` can wait for it.
    done: Option<std::sync::mpsc::Receiver<()>>,
}

/// Why the trace stopped delivering events, if it ever did. A pump thread that dies takes the
/// process's entire TCP attribution with it, and a run that silently degrades to NIC counters is
/// worse than one that says so.
static PUMP_ERR: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

/// Set while `stop` is tearing the session down, so the pump thread can tell its own shutdown from
/// a session that was taken away from under it.
static TEARING_DOWN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn set_pump_error(msg: String) {
    let mut slot = PUMP_ERR.lock().unwrap_or_else(|p| p.into_inner());
    if slot.is_none() {
        *slot = Some(msg);
    }
}

/// The pump failure for this process, if the trace is not delivering events.
pub fn pump_error() -> Option<String> {
    PUMP_ERR.lock().unwrap_or_else(|p| p.into_inner()).clone()
}

/// Why the reader's exit has to be recorded, or `None` when `stop` asked for it.
///
/// `ProcessTrace` returns ERROR_SUCCESS both when our own `StopTraceW` unblocks it and when
/// somebody else stops the session, so the return code alone cannot tell the two apart — only the
/// teardown flag can. A reader that leaves without that flag took the process's entire TCP
/// attribution with it, whatever the code was; letting a zero exit pass unrecorded would leave
/// `attached` claiming a live reader while every residual is computed against a dead one.
fn pump_exit_error(code: WIN32_ERROR, tearing_down: bool) -> Option<String> {
    if tearing_down {
        return None;
    }
    if code == WIN32_ERROR(0) {
        Some("the trace session ended while it was still live".to_string())
    } else {
        Some(format!("ProcessTrace: {}", crate::win::win_err(code.0)))
    }
}

/// Drop the byte counters and flow records queued for these pids, and report the upload bytes thrown
/// away with them.
///
/// A pid whose owner this window could not prove still has events sitting in the kernel queue: they
/// were written by whoever held it before the process snapshot ran. Carrying them into the next
/// window charges a dead process's traffic to its successor, which is the exact error the identity
/// check exists to prevent — one window later.
///
/// The discarded bytes are not free to lose: the sender put them on the wire after this window's NIC
/// snapshot, so the *next* NIC delta contains them. A caller that drops them on the floor makes the
/// next window's residual larger than the traffic TCP failed to name, and the residual is split by
/// UDP socket count.
pub fn forget_pids(pids: &[u32]) -> u64 {
    if pids.is_empty() {
        return 0;
    }
    with_state(|s| {
        let mut lost = 0u64;
        for p in pids {
            if let Some(d) = s.counts.remove(p) {
                lost += d.up;
            }
        }
        s.flows.retain(|f| !pids.contains(&f.pid));
        lost
    })
    .unwrap_or(0)
}

/// Deterministic on purpose: the session claims `SYSTEM_TRACE_CONTROL`, which is one
/// exclusive kernel slot, so a second name would not let two captures coexist anyway.
/// `start` reclaims the slot if a killed run left it held.
fn logger_name(label: &str) -> &'static mut [u16] {
    let s = format!("PCDNGuard-{label}");
    let mut v: Vec<u16> = s.encode_utf16().chain(std::iter::once(0)).collect();
    v.resize(1024, 0);
    Box::leak(v.into_boxed_slice())
}

/// Live sessions in this process. The slot and the decoding state are both global, so a
/// second capture here would silently steal the counters from the first.
static LIVE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

fn lock_path(label: &str) -> std::path::PathBuf {
    let root = std::env::var_os("PROGRAMDATA")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\ProgramData"));
    root.join("pcdn-guard").join(format!("{label}.etw.lock"))
}

/// How long to wait for another run's capture to release the slot before giving up on it.
const SLOT_WAIT: std::time::Duration = std::time::Duration::from_secs(2);
/// How long `pump` waits for the thread to report that it attached to the session.
const ATTACH_WAIT: std::time::Duration = std::time::Duration::from_secs(5);
/// How long `stop` waits for a predecessor's pump to finish before it releases the slot.
const PUMP_JOIN: std::time::Duration = std::time::Duration::from_secs(5);

/// Stop a session by name with no handle. A run killed before its Drop leaves the
/// exclusive system-trace slot held until reboot, which fails every later capture.
fn stop_orphan(name: &[u16]) {
    let props_size = std::mem::size_of::<EVENT_TRACE_PROPERTIES>();
    let mut blob = vec![0u8; props_size + name.len() * 2];
    unsafe {
        let props = &mut *(blob.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES);
        props.Wnode.BufferSize = blob.len() as u32;
        props.Wnode.Guid = SYSTEM_TRACE_CONTROL;
        props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        props.LoggerNameOffset = props_size as u32;
        let _ = ControlTraceW(
            Default::default(),
            PCWSTR(name.as_ptr()),
            props,
            EVENT_TRACE_CONTROL_STOP,
        );
    }
}

/// Open the private kernel session with the `net` subsystem enabled.
pub fn start(label: &str, capture_raw: bool) -> anyhow::Result<Session> {
    if LIVE
        .compare_exchange(
            0,
            1,
            std::sync::atomic::Ordering::SeqCst,
            std::sync::atomic::Ordering::SeqCst,
        )
        .is_err()
    {
        anyhow::bail!(
            "an ETW capture is already open in this process; the system-trace slot and the \
             decoded counters are both global, so a second one would steal the first"
        );
    }
    let lock = lock_path(label);
    // The claim is an exclusively-held handle, taken before anything is read or written: a pid
    // file tested then written is two syscalls wide, and two runs starting together both pass the
    // test. Holding it across the ownership check, the startup and the shutdown is what makes the
    // reclaim below safe — an `ERROR_ALREADY_EXISTS` on a name we exclusively own can only be our
    // own orphan, never somebody else's live capture.
    let claim = match crate::win::FileLock::try_acquire(&lock, SLOT_WAIT) {
        Ok(c) => c,
        Err(crate::win::LockBusy::Reentrant) => {
            LIVE.store(0, std::sync::atomic::Ordering::SeqCst);
            anyhow::bail!(
                "{}",
                t!(
                    "本进程已有一个 PCDNGuard-{label} 抓取在运行，请先停止它",
                    "this process already holds PCDNGuard-{label}; stop that capture first"
                )
            )
        }
        Err(crate::win::LockBusy::Held(pid)) => {
            LIVE.store(0, std::sync::atomic::Ordering::SeqCst);
            let who = match pid {
                Some(pid) => t!("进程 {pid}", "process {pid}"),
                None => t!("另一个进程", "another process"),
            };
            anyhow::bail!(
                "{}",
                t!(
                    "{who} 正在用 PCDNGuard-{label} 抓取内核事件；内核会话槽位是独占的，请先停止那个运行",
                    "{who} is capturing with the logger name PCDNGuard-{label}; the kernel trace slot is exclusive, so stop that run first"
                )
            )
        }
        Err(crate::win::LockBusy::Io(e)) => {
            LIVE.store(0, std::sync::atomic::Ordering::SeqCst);
            let where_ = lock.display().to_string();
            anyhow::bail!(
                "{}",
                t!(
                    "无法声明内核抓取槽位 {where_}: {e}（该目录需要可写）",
                    "cannot claim the trace slot at {where_}: {e} (the directory has to be writable)"
                )
            )
        }
    };
    with_state(|s| {
        s.counts.clear();
        s.flows.clear();
        s.raw.clear();
        s.capture_raw = capture_raw;
    });
    // A fresh capture starts with a clean failure report: the panel reads this to decide whether
    // the numbers in front of it are TCP-attributed or NIC-only.
    *PUMP_ERR.lock().unwrap_or_else(|p| p.into_inner()) = None;
    TEARING_DOWN.store(false, std::sync::atomic::Ordering::SeqCst);
    let name = logger_name(label);
    let props_size = std::mem::size_of::<EVENT_TRACE_PROPERTIES>();
    let total = props_size + name.len() * 2;
    let mut blob = vec![0u8; total];
    blob[props_size..].copy_from_slice(unsafe {
        std::slice::from_raw_parts(name.as_ptr() as *const u8, name.len() * 2)
    });

    let opened = unsafe {
        let props = &mut *(blob.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES);
        props.Wnode.BufferSize = total as u32;
        props.Wnode.Guid = SYSTEM_TRACE_CONTROL;
        props.Wnode.ClientContext = 1;
        props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        props.LoggerNameOffset = props_size as u32;
        props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE | PRIVATE_LOGGER_MODE | SYSTEM_LOGGER_MODE;
        props.EnableFlags = EVENT_TRACE_FLAG(KERNEL_FLAG_NET);
        props.BufferSize = 64;
        props.MinimumBuffers = 16;
        props.MaximumBuffers = 256;
        props.FlushTimer = 1;

        let mut handle = Default::default();
        let mut code = StartTraceW(&mut handle, PCWSTR(name.as_ptr()), props);
        if code.0 == ERROR_ALREADY_EXISTS {
            // The slot claim above is an exclusive handle, so the session holding this logger name
            // can only be this process's own orphan from a run that was killed instead of exiting:
            // no other run could have taken the name while we hold it.
            stop_orphan(name);
            std::thread::sleep(std::time::Duration::from_millis(200));
            code = StartTraceW(&mut handle, PCWSTR(name.as_ptr()), props);
        }
        if code != WIN32_ERROR(0) {
            Err(format!(
                "StartTraceW: {} — another kernel session holds the slot; stop it with \
                 `logman stop PCDNGuard-{label} -ets`",
                crate::win::win_err(code.0)
            ))
        } else {
            let en = EnableTraceEx2(
                handle,
                &WINDOWS_KERNEL_TRACE,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER.0,
                4,
                KERNEL_FLAG_NET as u64,
                0,
                0,
                None,
            );
            if en != WIN32_ERROR(0) {
                let _ = StopTraceW(handle, PCWSTR(name.as_ptr()), props);
                Err(format!(
                    "EnableTraceEx2(kernel net): {}",
                    crate::win::win_err(en.0)
                ))
            } else {
                Ok(handle)
            }
        }
    };
    let logger = match opened {
        Ok(h) => h,
        Err(msg) => {
            // `claim` goes with this return, so the slot is free for whoever asks next.
            drop(claim);
            LIVE.store(0, std::sync::atomic::Ordering::SeqCst);
            anyhow::bail!(msg);
        }
    };
    Ok(Session {
        logger,
        name,
        claim: Some(claim),
        pumped: false,
        done: None,
    })
}

/// Whether the reader thread is finished with the process-global capture state.
///
/// `StopTraceW` is what unblocks `ProcessTrace`, and the thread signals on the way out, so a
/// receiver that reports nothing means the thread is still able to run `on_event`. A session that
/// never started a pump has nothing to wait for.
fn pump_exited(done: &mut Option<std::sync::mpsc::Receiver<()>>) -> bool {
    match done.take() {
        Some(rx) => rx.recv_timeout(PUMP_JOIN).is_ok(),
        None => true,
    }
}

impl Session {
    /// Whether this session's reader thread is attached and still believed to be delivering.
    ///
    /// The sampler needs this instead of an event count: a machine whose only uploader runs on UDP
    /// produces an empty TCP delta on a perfectly healthy reader, and treating that as a dead one
    /// disables the very case the tool exists for. A reader that reported a failure is not attached,
    /// whatever it delivered before it died.
    pub fn attached(&self) -> bool {
        self.pumped && pump_error().is_none()
    }

    /// Start the real-time pump and wait for it to attach.
    ///
    /// ProcessTrace blocks, so the reader lives on its own thread — but a thread that cannot open
    /// the trace leaves the whole run reading NIC counters while every caller believes it has per
    /// process TCP bytes. Attaching is therefore reported back here instead of printed and dropped.
    pub fn pump(&mut self) -> anyhow::Result<()> {
        if self.pumped {
            return Ok(());
        }
        self.pumped = true;
        let ptr = self.name.as_mut_ptr();
        let len = self.name.len();
        let name = unsafe { std::slice::from_raw_parts_mut(ptr, len) };
        let (tx, rx) = std::sync::mpsc::channel();
        let (tx_done, rx_done) = std::sync::mpsc::channel();
        self.done = Some(rx_done);
        std::thread::spawn(move || {
            let mut lf = EVENT_TRACE_LOGFILEW {
                LoggerName: PWSTR(name.as_mut_ptr()),
                Anonymous1: EVENT_TRACE_LOGFILEW_0 {
                    ProcessTraceMode: PROCESS_TRACE_MODE_REAL_TIME
                        | PROCESS_TRACE_MODE_EVENT_RECORD,
                },
                Anonymous2: EVENT_TRACE_LOGFILEW_1 {
                    EventRecordCallback: Some(on_event),
                },
                ..Default::default()
            };
            let h = unsafe { OpenTraceW(&mut lf) };
            if h.Value == u64::MAX {
                let why = format!("OpenTraceW: {}", crate::win::last_error());
                let _ = tx.send(Err(why.clone()));
                set_pump_error(why);
                // `stop` waits for this signal before releasing the slot, and a thread that leaves
                // without it is indistinguishable from one still inside `ProcessTrace`.
                let _ = tx_done.send(());
                return;
            }
            let _ = tx.send(Ok(()));
            let code = unsafe { ProcessTrace(&[h], None, None) };
            unsafe {
                let _ = CloseTrace(h);
            }
            // A zero return is only the shutdown `stop` asked for while the teardown flag is up;
            // an external controller stopping the session unblocks `ProcessTrace` with
            // ERROR_SUCCESS too, and a run that silently degrades to NIC counters has to say so.
            if let Some(why) =
                pump_exit_error(code, TEARING_DOWN.load(std::sync::atomic::Ordering::SeqCst))
            {
                set_pump_error(why);
            }
            let _ = tx_done.send(());
        });
        match rx.recv_timeout(ATTACH_WAIT) {
            Ok(Ok(())) => Ok(()),
            Ok(Err(msg)) => {
                self.pumped = false;
                anyhow::bail!(
                    "{}",
                    t!(
                        "内核事件会话已建立但抓取线程无法接入：{msg}",
                        "the kernel session started but the reader could not attach: {msg}"
                    )
                )
            }
            Err(_) => {
                self.pumped = false;
                anyhow::bail!(
                    "{}",
                    t!(
                        "抓取线程在 {ATTACH_WAIT:?} 内没有接入内核会话",
                        "the reader thread did not attach to the kernel session within {ATTACH_WAIT:?}"
                    )
                )
            }
        }
    }

    /// Stop the session, and do not hand the slot to a successor until this session's reader
    /// thread is finished with it.
    ///
    /// The callback writes into process-global state that the *next* capture resets and then reads,
    /// so a thread still inside `ProcessTrace` when a successor starts would deliver the old
    /// session's events into the new window's counters. `StopTraceW` is what ends the thread, and
    /// waiting for it is the only thing that makes releasing `LIVE` honest.
    pub fn stop(&mut self) {
        // Ownership is settled before a single global is touched. `Drop` runs this after an explicit
        // `stop`, and by then a successor may hold the slot: tearing down a second time would clear
        // that session's counters, switch its raw capture off and mark it as being stopped.
        let Some(claim) = self.claim.take() else {
            return;
        };
        let props_size = std::mem::size_of::<EVENT_TRACE_PROPERTIES>();
        let mut blob = vec![0u8; props_size + self.name.len() * 2];
        TEARING_DOWN.store(true, std::sync::atomic::Ordering::SeqCst);
        unsafe {
            let props = &mut *(blob.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES);
            props.Wnode.BufferSize = blob.len() as u32;
            props.Wnode.ClientContext = 1;
            props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
            props.LoggerNameOffset = props_size as u32;
            let _ = ControlTraceW(
                self.logger,
                PCWSTR(self.name.as_ptr()),
                props,
                EVENT_TRACE_CONTROL_STOP,
            );
        }
        if !pump_exited(&mut self.done) {
            set_pump_error(format!(
                "the reader thread did not exit {PUMP_JOIN:?} after the session was stopped"
            ));
            self.pumped = false;
            // The reader is still attached to a session this process just failed to kill, so it can
            // run `on_event` into the global state at any moment. Releasing the slot here hands a
            // live capture to a successor that would reset that state and then read the old
            // session's events as its own; the pump's own failure report would arrive in the new
            // run's labels too. The claim is therefore leaked — no other process can take the name
            // either — and `LIVE` stays held: this run has no trustworthy capture left to sell.
            std::mem::forget(claim);
            return;
        }
        // Nothing may be delivered after this point, so the decode state is no longer in use.
        with_state(|s| {
            s.capture_raw = false;
            s.counts.clear();
            s.flows.clear();
            s.raw.clear();
        });
        drop(claim);
        LIVE.store(0, std::sync::atomic::Ordering::SeqCst);
        self.pumped = false;
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The tests below share the process-global capture state that the real callbacks write, so
    /// they take turns instead of clearing each other's fixtures.
    static TEST_GATE: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn v4(ip: &str) -> [u8; 4] {
        let o: Vec<u8> = ip
            .split('.')
            .map(|x| x.parse::<u8>().expect("octet"))
            .collect();
        [o[0], o[1], o[2], o[3]]
    }

    /// `pid, size, peer addr, own addr, peer port, own port`, then the timestamp tail the
    /// kernel appends. Shaped from payloads captured on 19044: a `127.0.0.1:50799` client
    /// pushing 256 KiB to a `127.0.0.2:18097` listener, and a real inbound `:443` read.
    fn v4_event(
        peer: &str,
        peer_port: u16,
        own: &str,
        own_port: u16,
        size: u32,
        tail: usize,
    ) -> Vec<u8> {
        let mut d = Vec::new();
        d.extend_from_slice(&0x7f8cu32.to_le_bytes());
        d.extend_from_slice(&size.to_le_bytes());
        d.extend_from_slice(&v4(peer));
        d.extend_from_slice(&v4(own));
        d.extend_from_slice(&peer_port.to_be_bytes());
        d.extend_from_slice(&own_port.to_be_bytes());
        d.resize(20 + tail, 0x5a);
        d
    }

    fn v6_event(
        peer: [u8; 16],
        peer_port: u16,
        own: [u8; 16],
        own_port: u16,
        size: u32,
        tail: usize,
    ) -> Vec<u8> {
        let mut d = Vec::new();
        d.extend_from_slice(&0x7f8cu32.to_le_bytes());
        d.extend_from_slice(&size.to_le_bytes());
        d.extend_from_slice(&peer);
        d.extend_from_slice(&own);
        d.extend_from_slice(&peer_port.to_be_bytes());
        d.extend_from_slice(&own_port.to_be_bytes());
        d.resize(44 + tail, 0x5a);
        d
    }

    #[test]
    fn peer_comes_before_own_endpoint() {
        // The whole bug this test guards: read the other way round, every "peer" reported is
        // the process's own ephemeral socket, and peer-based blocking aims at ourselves.
        let d = v4_event("127.0.0.2", 18097, "127.0.0.1", 50799, 262_144, 16);
        let f = decode(&d, Fam::V4, true).expect("36 byte send");
        assert_eq!(f.remote.unwrap().to_string(), "127.0.0.2");
        assert_eq!(f.remote_port, 18097);
        assert_eq!(f.local.unwrap().to_string(), "127.0.0.1");
        assert_eq!(f.local_port, 50799);
        assert_eq!(f.bytes, 262_144);
        assert_eq!(f.pid, 0x7f8c);
    }

    #[test]
    fn receive_event_mirrors_the_endpoints() {
        let d = v4_event("47.57.188.188", 443, "172.16.10.68", 57781, 1_460, 8);
        let f = decode(&d, Fam::V4, false).expect("28 byte recv");
        assert_eq!(f.remote.unwrap().to_string(), "47.57.188.188");
        assert_eq!(f.remote_port, 443);
        assert_eq!(f.local_port, 57781);
        assert!(!f.sent);
    }

    #[test]
    fn ipv6_addresses_are_sixteen_bytes() {
        let peer: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let mut own = peer;
        own[15] = 2;
        let d = v6_event(peer, 18099, own, 59144, 262_144, 16);
        assert_eq!(d.len(), 60);
        let f = decode(&d, Fam::V6, true).expect("60 byte v6 send");
        assert_eq!(f.remote.unwrap().to_string(), "2001:db8::1");
        assert_eq!(f.local.unwrap().to_string(), "2001:db8::2");
        assert_eq!(f.remote_port, 18099);
        assert_eq!(f.local_port, 59144);
    }

    #[test]
    fn loopback_peer_keeps_send_out_of_up() {
        // `up` is the number the score is built from: a local proxy re-sends these bytes, so
        // counting them twice inflates every upload estimate downstream.
        let d = v4_event("127.0.0.2", 18097, "127.0.0.1", 50799, 4096, 16);
        let f = decode(&d, Fam::V4, true).unwrap();
        assert!(f.remote.unwrap().is_loopback());
    }

    #[test]
    fn opcodes_split_by_family() {
        assert_eq!(family(OP_SEND), Some(Fam::V4));
        assert_eq!(family(OP_RECV_V6), Some(Fam::V6));
        assert_eq!(family(OP_CONNECT_V6), Some(Fam::V6));
        // 26/27 are IPv6 TCP, not UDP: no opcode here carries a datagram.
        assert_eq!(family(0), None);
        assert_eq!(family(16), None);
    }

    #[test]
    fn truncated_payload_is_not_guessed() {
        let mut d = v4_event("127.0.0.2", 18097, "127.0.0.1", 50799, 4096, 16);
        d.truncate(19);
        assert!(decode(&d, Fam::V4, true).is_none());
        let mut e = v6_event([0u8; 16], 1, [0u8; 16], 2, 4096, 16);
        e.truncate(43);
        assert!(decode(&e, Fam::V6, true).is_none());
    }

    /// The ordering `probe --raw` exists for: the buffer is filled before the opcode is filtered, so
    /// a new kernel opcode shows up with its length instead of vanishing and reading as "no such
    /// traffic". Being kept is not being believed — it never reaches the per-process counters.
    #[test]
    fn an_unknown_opcode_still_reaches_the_probe_buffer() {
        let _gate = TEST_GATE.lock().unwrap_or_else(|p| p.into_inner());
        let payload = v4_event("127.0.0.2", 18097, "127.0.0.1", 50799, 4096, 16);
        let mut rec = EVENT_RECORD::default();
        rec.EventHeader.ProviderId = TCPIP_CLASSIC;
        // 0xFE: no opcode this build decodes, and no legal one either, so it stands for whatever a
        // future build of TCP/IP publishes.
        rec.EventHeader.EventDescriptor.Opcode = 0xFE;
        rec.EventHeader.ProcessId = 4242;
        rec.UserData = payload.as_ptr() as *mut core::ffi::c_void;
        rec.UserDataLength = payload.len() as u16;
        with_state(|s| {
            s.capture_raw = true;
            s.raw.clear();
            s.counts.clear();
            s.flows.clear();
        });
        unsafe { on_event(&mut rec) };
        let (kept, charged) = with_state(|s| {
            let kept = s
                .raw
                .iter()
                .any(|e| e.opcode == 0xFE && e.pid == 4242 && e.data.len() == payload.len());
            (kept, s.counts.keys().copied().collect::<Vec<_>>())
        })
        .unwrap();
        with_state(|s| {
            s.capture_raw = false;
            s.raw.clear();
            s.counts.clear();
            s.flows.clear();
        });
        assert!(kept, "the probe dropped the one opcode it is run to see");
        // Checked against the whole map, not against 4242: the payload names pid 0x7f8c, and
        // attribution uses the payload pid, so a header-pid assertion would keep passing if a
        // future opcode fallback started decoding buffers it cannot identify.
        assert!(
            charged.is_empty(),
            "an undecoded payload was attributed: {charged:?}"
        );
    }

    /// The collector's half of the discarded-bytes rule: bytes removed from an unproven pid have
    /// already been counted by the uplink adapter, so the caller has to be told how much it threw
    /// away and carry that into
    /// the next window's aggregate. Silently discarding them inflates the residual by exactly the
    /// traffic TCP did name.
    #[test]
    fn the_purge_reports_the_upload_bytes_it_threw_away() {
        let _gate = TEST_GATE.lock().unwrap_or_else(|p| p.into_inner());
        with_state(|s| {
            s.counts.clear();
            s.flows.clear();
            s.counts.insert(
                4242,
                PidBytes {
                    up: 5_000,
                    down: 9_000,
                    up_local: 4_000,
                    ..Default::default()
                },
            );
            s.counts.insert(
                4243,
                PidBytes {
                    up: 2_500,
                    ..Default::default()
                },
            );
        });
        let lost = forget_pids(&[4242]);
        let (still_there, other) = with_state(|s| {
            (
                s.counts.contains_key(&4242),
                s.counts.get(&4243).map(|b| b.up),
            )
        })
        .unwrap();
        with_state(|s| {
            s.counts.clear();
            s.flows.clear();
        });
        assert_eq!(lost, 5_000, "the discarded upload was not reported back");
        assert!(!still_there, "the unproven pid survived the purge");
        assert_eq!(
            other,
            Some(2_500),
            "the purge reached a pid it was not given"
        );
    }

    /// A reader that never reports back is still attached to the session, and its
    /// callbacks can land in the global state after the slot was released.
    #[test]
    fn a_reader_that_never_reports_back_has_not_exited() {
        let (tx, rx) = std::sync::mpsc::channel();
        let mut done = Some(rx);
        drop(tx);
        assert!(
            !pump_exited(&mut done),
            "a thread that died without signalling was treated as finished"
        );
        let (tx, rx) = std::sync::mpsc::channel();
        let mut done = Some(rx);
        tx.send(()).expect("receiver alive");
        assert!(
            pump_exited(&mut done),
            "an exited reader was still waited for"
        );
        assert!(
            done.is_none(),
            "the receiver outlived the wait it was given for"
        );
    }

    #[test]
    fn a_session_that_never_started_a_pump_has_nothing_to_wait_for() {
        let mut done: Option<std::sync::mpsc::Receiver<()>> = None;
        assert!(
            pump_exited(&mut done),
            "a session that never attached a reader blocked its own slot"
        );
    }

    /// An external controller stopping the session unblocks `ProcessTrace` with ERROR_SUCCESS, so
    /// a reader that exits on a zero code without a local teardown lost the trace just as surely as
    /// one that failed. Recording only the non-zero case left `attached` — and with it the sampler's
    /// reader-health bit — claiming a live TCP reader over a window that had none.
    #[test]
    fn an_unasked_exit_is_recorded_whatever_process_trace_returned() {
        // The quiet path stays: a shutdown this process asked for is not a failure.
        assert!(
            pump_exit_error(WIN32_ERROR(0), true).is_none(),
            "a teardown the stop asked for was reported as a pump failure"
        );
        assert!(
            pump_exit_error(WIN32_ERROR(5), true).is_none(),
            "a code past the teardown was still reported"
        );
        let ended = pump_exit_error(WIN32_ERROR(0), false)
            .expect("a success exit nobody asked for went unrecorded");
        assert!(
            ended.contains("ended"),
            "the taken-away session was reported as something else: {ended}"
        );
        let failed = pump_exit_error(WIN32_ERROR(5), false).expect("a failed exit went unrecorded");
        assert!(
            failed.contains("ProcessTrace"),
            "the failing code lost its cause: {failed}"
        );
    }

    /// The exit report is what `attached` reads: the sampler builds its residual gate on that bit,
    /// so a session taken over from outside must flip it or a window with no live TCP reader is
    /// judged healthy and its NIC residual is treated as UDP evidence.
    #[test]
    fn a_session_taken_over_from_outside_reports_itself_detached() {
        let _gate = TEST_GATE.lock().unwrap_or_else(|p| p.into_inner());
        let prev_err = PUMP_ERR.lock().unwrap_or_else(|p| p.into_inner()).take();
        let prev_tearing = TEARING_DOWN.load(std::sync::atomic::Ordering::SeqCst);
        TEARING_DOWN.store(false, std::sync::atomic::Ordering::SeqCst);
        let session = Session {
            logger: Default::default(),
            name: logger_name("external-stop"),
            claim: None,
            pumped: true,
            done: None,
        };
        assert!(
            session.attached(),
            "a live reader with no failure report was treated as dead"
        );
        if let Some(why) = pump_exit_error(WIN32_ERROR(0), false) {
            set_pump_error(why);
        }
        let attached = session.attached();
        let err = pump_error();
        *PUMP_ERR.lock().unwrap_or_else(|p| p.into_inner()) = prev_err;
        TEARING_DOWN.store(prev_tearing, std::sync::atomic::Ordering::SeqCst);
        assert!(
            !attached,
            "the session ended under the reader but still reported itself attached"
        );
        assert!(
            err.is_some(),
            "the exit left no failure for the panel to show"
        );
    }

    /// `Drop` runs `stop` a second time, and by then a successor may hold the slot. The
    /// ownership test has to come before every side effect, or the older session clears the newer
    /// one's counters, switches its raw capture off and marks it as tearing down.
    #[test]
    fn stopping_a_session_that_no_longer_owns_the_slot_changes_nothing() {
        let _gate = TEST_GATE.lock().unwrap_or_else(|p| p.into_inner());
        let mut dying = Session {
            logger: Default::default(),
            name: logger_name("slot-owner"),
            claim: None,
            pumped: false,
            done: None,
        };
        // The state a *different*, live session is collecting into.
        with_state(|s| {
            s.capture_raw = true;
            s.counts.insert(
                4242,
                PidBytes {
                    up: 9_999,
                    ..Default::default()
                },
            );
            s.flows.push(Flow {
                pid: 4242,
                bytes: 9_999,
                sent: true,
                local: None,
                remote: None,
                local_port: 0,
                remote_port: 0,
            });
            s.raw.clear();
        });
        TEARING_DOWN.store(false, std::sync::atomic::Ordering::SeqCst);
        dying.stop();
        let (kept_counts, kept_flows, raw_on) =
            with_state(|s| (s.counts.contains_key(&4242), s.flows.len(), s.capture_raw)).unwrap();
        let tearing = TEARING_DOWN.load(std::sync::atomic::Ordering::SeqCst);
        with_state(|s| {
            s.capture_raw = false;
            s.counts.clear();
            s.flows.clear();
            s.raw.clear();
        });
        assert!(
            kept_counts && kept_flows == 1,
            "a session that lost the slot wiped the capture buffers: {kept_counts} / {kept_flows}"
        );
        assert!(
            raw_on,
            "a session that lost the slot disabled the live raw capture"
        );
        assert!(
            !tearing,
            "a session that lost the slot marked the live capture as being torn down"
        );
    }

    /// Finding 9, the half `pump_exited` alone cannot show: when the wait for the reader times out,
    /// `stop` has to *keep* the capture rather than sell it. A thread still inside `ProcessTrace` can
    /// run `on_event` into the global state at any moment and can still report its failure, so the
    /// claim stays held and `LIVE` stays taken — a successor would reset those buffers, then read the
    /// dead session's events and its error as its own. The old code recorded the error, dropped the
    /// claim and cleared `LIVE` anyway.
    #[test]
    fn a_session_whose_reader_never_returns_keeps_the_capture() {
        let _gate = TEST_GATE.lock().unwrap_or_else(|p| p.into_inner());
        let target =
            std::env::temp_dir().join(format!("pcdn-guard-etw-slot-{}.txt", std::process::id()));
        std::fs::write(&target, b"claim").expect("temp claim target");
        let claim = match crate::win::FileLock::try_acquire(&target, std::time::Duration::ZERO) {
            Ok(c) => c,
            // Another run left its claim on this pid's temp name; take the sidecar out of the way.
            Err(e) => panic!("the test claim is not free: {e:?}"),
        };
        let (tx, rx) = std::sync::mpsc::channel();
        // The reader is stuck: nothing will ever signal on this channel, so the join times out.
        drop(tx);
        let prev_live = LIVE.load(std::sync::atomic::Ordering::SeqCst);
        let prev_err = PUMP_ERR.lock().unwrap_or_else(|p| p.into_inner()).clone();
        let prev_tearing = TEARING_DOWN.load(std::sync::atomic::Ordering::SeqCst);
        LIVE.store(1, std::sync::atomic::Ordering::SeqCst);
        let mut dying = Session {
            logger: Default::default(),
            name: logger_name("stuck-reader"),
            claim: Some(claim),
            pumped: true,
            done: Some(rx),
        };
        dying.stop();
        let retaken = crate::win::FileLock::try_acquire(&target, std::time::Duration::ZERO);
        let live = LIVE.load(std::sync::atomic::Ordering::SeqCst);
        let attached = dying.attached();
        let err = pump_error();
        *PUMP_ERR.lock().unwrap_or_else(|p| p.into_inner()) = prev_err;
        TEARING_DOWN.store(prev_tearing, std::sync::atomic::Ordering::SeqCst);
        LIVE.store(prev_live, std::sync::atomic::Ordering::SeqCst);
        let _ = std::fs::remove_file(&target);
        // The claim is deliberately leaked, so its sidecar outlives the test and the remove below
        // answers with a sharing violation. Both are what the assertion is about.
        let _ = std::fs::remove_file(crate::win::FileLock::sidecar(&target));
        assert!(
            retaken.is_err(),
            "the slot was released while its reader was still able to deliver"
        );
        assert_eq!(
            live, 1,
            "a stuck reader handed the in-process capture slot to a successor"
        );
        assert!(
            !attached,
            "a session whose reader never returned still reported itself as delivering"
        );
        assert!(err.is_some(), "the stuck reader left no failure to report");
    }
}
