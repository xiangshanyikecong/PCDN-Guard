use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;

use windows::core::{GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::WIN32_ERROR;
use windows::Win32::System::Diagnostics::Etw::{
    CloseTrace, ControlTraceW, EnableTraceEx2, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
    EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_FLAG, EVENT_TRACE_LOGFILEW, EVENT_TRACE_LOGFILEW_0,
    EVENT_TRACE_LOGFILEW_1, EVENT_TRACE_PROPERTIES, EVENT_TRACE_REAL_TIME_MODE, EVENT_RECORD,
    OpenTraceW, ProcessTrace, PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME,
    StartTraceW, StopTraceW, WNODE_FLAG_TRACED_GUID,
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
pub const OP_SEND: u8 = 10;
pub const OP_RECV: u8 = 11;
pub const OP_ACCEPT: u8 = 12;
pub const OP_CLOSE: u8 = 13;
pub const OP_CONNECT: u8 = 15;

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
    STATE.lock().ok().map(|mut g| f(g.get_or_insert_with(State::default)))
}

/// IPv4 data event: u32 pid, u32 bytes, local ip, remote ip, u16 local port (BE), u16 remote
/// port (BE). Sends are 36 bytes (two extra timestamps follow the ports), receives 28; both
/// keep the addresses at the same offsets. Shorter/longer payloads keep the counters but
/// leave the addresses out, so IPv6 traffic still reaches the right process.
fn decode(data: &[u8], sent: bool) -> Option<Flow> {
    if data.len() < 20 {
        return None;
    }
    let le = |r: std::ops::Range<usize>| -> Option<[u8; 4]> { data.get(r).and_then(|x| x.try_into().ok()) };
    let pid = u32::from_le_bytes(le(0..4)?);
    let bytes = u32::from_le_bytes(le(4..8)?) as u64;
    let v4 = data.len() == 28 || data.len() == 36;
    let (local, remote) = if v4 {
        (
            Some(IpAddr::from(le(8..12)?)),
            Some(IpAddr::from(le(12..16)?)),
        )
    } else {
        (None, None)
    };
    let local_port = u16::from_be_bytes(data[16..18].try_into().ok()?);
    let remote_port = u16::from_be_bytes(data[18..20].try_into().ok()?);
    Some(Flow {
        pid,
        bytes,
        sent,
        local,
        remote,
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
    let sent = op == OP_SEND;
    with_state(|s| {
        if s.capture_raw && s.raw.len() < RAW_CAP {
            s.raw.push(RawEvent {
                opcode: op,
                pid: h.ProcessId,
                data: data.to_vec(),
            });
        }
        if !sent && op != OP_RECV {
            if op == OP_CLOSE || op == OP_CONNECT || op == OP_ACCEPT {
                if let Some(f) = decode(data, sent) {
                    let e = s.counts.entry(f.pid).or_default();
                    if op == OP_CLOSE {
                        e.closes += 1;
                    } else {
                        e.opens += 1;
                    }
                }
            }
            return;
        }
        match decode(data, sent) {
            Some(f) => {
                let local_only = f.remote.is_some_and(|ip| ip.is_loopback());
                let e = s.counts.entry(f.pid).or_default();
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
            None => {
                UNDECODED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }
    });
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
            PCWSTR(name.as_ptr() as *const u16),
            props,
            EVENT_TRACE_CONTROL_STOP,
        );
    }
}

/// Open the private kernel session with the `net` subsystem enabled.
pub fn start(label: &str, capture_raw: bool) -> anyhow::Result<Session> {
    with_state(|s| {
        s.counts.clear();
        s.flows.clear();
        s.raw.clear();
        s.capture_raw = capture_raw;
    });
    let name = logger_name(label);
    let props_size = std::mem::size_of::<EVENT_TRACE_PROPERTIES>();
    let total = props_size + name.len() * 2;
    let mut blob = vec![0u8; total];
    blob[props_size..].copy_from_slice(unsafe {
        std::slice::from_raw_parts(name.as_ptr() as *const u8, name.len() * 2)
    });

    unsafe {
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
        let mut code = StartTraceW(&mut handle, PCWSTR(name.as_ptr() as *const u16), props);
        if code.0 == ERROR_ALREADY_EXISTS {
            // Ours, from a run that was killed instead of exiting: reclaim the slot.
            stop_orphan(&name);
            std::thread::sleep(std::time::Duration::from_millis(200));
            code = StartTraceW(&mut handle, PCWSTR(name.as_ptr() as *const u16), props);
        }
        if code != WIN32_ERROR(0) {
            anyhow::bail!(
                "StartTraceW: {} — another kernel session holds the slot; \
                 stop it with `logman stop PCDNGuard-<label> -ets`",
                crate::win::win_err(code.0)
            );
        }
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
            let _ = StopTraceW(handle, PCWSTR(name.as_ptr() as *const u16), props);
            anyhow::bail!("EnableTraceEx2(kernel net): {}", crate::win::win_err(en.0));
        }
        Ok(Session {
            logger: handle,
            name,
            pumped: false,
        })
    }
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
                PCWSTR(self.name.as_ptr() as *const u16),
                props,
                EVENT_TRACE_CONTROL_STOP,
            );
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.stop();
    }
}
