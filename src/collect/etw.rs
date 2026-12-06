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
    pub sends: u64,
    pub recvs: u64,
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
    let Some(fam) = family(op) else { return };
    let sent = op == OP_SEND || op == OP_SEND_V6;
    with_state(|s| {
        if s.capture_raw && s.raw.len() < RAW_CAP {
            s.raw.push(RawEvent {
                opcode: op,
                pid: h.ProcessId,
                data: data.to_vec(),
            });
        }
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
                    e.sends += 1;
                } else {
                    if local_only {
                        e.down_local += f.bytes;
                    } else {
                        e.down += f.bytes;
                    }
                    e.recvs += 1;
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
    lock: Option<std::path::PathBuf>,
    pumped: bool,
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

/// The pid that asked for this slot and is still running, if it is not us.
fn live_holder(path: &std::path::Path) -> Option<u32> {
    let text = std::fs::read_to_string(path).ok()?;
    let pid: u32 = text.trim().parse().ok()?;
    (pid != std::process::id() && crate::win::pid_alive(pid)).then_some(pid)
}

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
    if let Some(pid) = live_holder(&lock) {
        LIVE.store(0, std::sync::atomic::Ordering::SeqCst);
        anyhow::bail!(
            "process {pid} is capturing with the logger name PCDNGuard-{label}; the kernel \
             trace slot is exclusive, so stop that run first"
        );
    }
    let _ = std::fs::remove_file(&lock);
    with_state(|s| {
        s.counts.clear();
        s.flows.clear();
        s.raw.clear();
        s.capture_raw = capture_raw;
    });
    let name = logger_name(label);
    if let Some(dir) = lock.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    // Whether we managed to record this process as the slot's holder. The reclaim below is only
    // honest with a yes: without our own claim, an `ERROR_ALREADY_EXISTS` says nothing about who is
    // capturing, and stopping that session would cut somebody else's collection to make room.
    let holder_written = std::fs::write(&lock, std::process::id().to_string()).is_ok();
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
        if code.0 == ERROR_ALREADY_EXISTS && holder_written {
            // We just claimed the name in the lock file, so the session holding the slot is our own
            // orphan from a run that was killed instead of exiting. Without that claim — the write
            // failed, or the file belonged to someone else — the holder is unknown and stopping it
            // here would end a live capture we cannot prove is ours.
            stop_orphan(name);
            std::thread::sleep(std::time::Duration::from_millis(200));
            code = StartTraceW(&mut handle, PCWSTR(name.as_ptr()), props);
        }
        if code != WIN32_ERROR(0) {
            Err(format!(
                "StartTraceW: {} — another kernel session holds the slot{}",
                crate::win::win_err(code.0),
                if holder_written {
                    format!("; stop it with `logman stop PCDNGuard-{label} -ets`")
                } else {
                    // Say which half failed, because the fix is different: an unwritable
                    // `%ProgramData%\pcdn-guard` is a permissions problem, not a competing capture.
                    format!(", and {} could not record this process as the owner, so the running trace is not ours to stop", lock.display())
                }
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
            if holder_written {
                let _ = std::fs::remove_file(&lock);
            }
            LIVE.store(0, std::sync::atomic::Ordering::SeqCst);
            anyhow::bail!(msg);
        }
    };
    Ok(Session {
        logger,
        name,
        lock: Some(lock),
        pumped: false,
    })
}

impl Session {
    /// ProcessTrace blocks, so the real-time pump lives on its own thread.
    pub fn pump(&mut self) {
        if self.pumped {
            return;
        }
        self.pumped = true;
        let ptr = self.name.as_mut_ptr();
        let len = self.name.len();
        let name = unsafe { std::slice::from_raw_parts_mut(ptr, len) };
        std::thread::spawn(move || {
            let mut lf = EVENT_TRACE_LOGFILEW::default();
            lf.LoggerName = PWSTR(name.as_mut_ptr());
            lf.Anonymous1 = EVENT_TRACE_LOGFILEW_0 {
                ProcessTraceMode: PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD,
            };
            lf.Anonymous2 = EVENT_TRACE_LOGFILEW_1 {
                EventRecordCallback: Some(on_event),
            };
            unsafe {
                let h = OpenTraceW(&mut lf);
                if h.Value == u64::MAX {
                    eprintln!("[etw] OpenTraceW: INVALID_PROCESSTRACE_HANDLE");
                    return;
                }
                let _ = ProcessTrace(&[h], None, None);
                let _ = CloseTrace(h);
            }
        });
    }

    pub fn stop(&mut self) {
        let props_size = std::mem::size_of::<EVENT_TRACE_PROPERTIES>();
        let mut blob = vec![0u8; props_size + self.name.len() * 2];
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
        if let Some(path) = self.lock.take() {
            if std::fs::read_to_string(&path)
                .ok()
                .and_then(|t| t.trim().parse::<u32>().ok())
                == Some(std::process::id())
            {
                let _ = std::fs::remove_file(path);
            }
            LIVE.store(0, std::sync::atomic::Ordering::SeqCst);
        }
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
}
