use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use windows::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6TABLE_OWNER_PID, MIB_TCPTABLE_OWNER_PID,
    MIB_UDP6TABLE_OWNER_PID, MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Proto {
    Tcp,
    Udp,
}

impl Proto {
    pub fn as_str(self) -> &'static str {
        match self {
            Proto::Tcp => "tcp",
            Proto::Udp => "udp",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Conn {
    pub pid: u32,
    pub proto: Proto,
    pub local: IpAddr,
    pub local_port: u16,
    /// Only meaningful for TCP; UDP endpoint tables expose no remote side.
    pub remote: Option<IpAddr>,
    pub remote_port: u16,
    pub state: u32,
}

pub const TCP_ESTABLISHED: u32 = 5;
pub const TCP_LISTEN: u32 = 2;

fn from_v4(raw: u32) -> Ipv4Addr {
    // The u32's in-memory representation already holds the octets in network order.
    Ipv4Addr::from(raw.to_ne_bytes())
}

fn from_v6(raw: &[u8; 16]) -> Ipv6Addr {
    Ipv6Addr::from(*raw)
}

/// On this platform the table ports come back in network byte order in the low 16 bits.
fn port(raw: u32) -> u16 {
    u16::from_be((raw & 0xFFFF) as u16)
}

fn grow<T, R>(
    mut probe: impl FnMut(*mut core::ffi::c_void, *mut u32) -> u32,
    mut read: impl FnMut(*mut core::ffi::c_void, usize) -> Vec<R>,
    hint: usize,
) -> Vec<R> {
    let mut size: u32 = (hint * std::mem::size_of::<T>()) as u32;
    for _ in 0..8 {
        let mut buf = vec![0u8; size as usize];
        let code = probe(buf.as_mut_ptr() as *mut core::ffi::c_void, &mut size);
        if code == 0 {
            return read(buf.as_mut_ptr() as *mut core::ffi::c_void, 0);
        }
        if code != ERROR_INSUFFICIENT_BUFFER.0 {
            return Vec::new();
        }
        size = size.max(std::mem::size_of::<T>() as u32);
    }
    Vec::new()
}

pub fn tcp_v4() -> Vec<Conn> {
    grow::<MIB_TCPTABLE_OWNER_PID, Conn>(
        |p, n| unsafe {
            GetExtendedTcpTable(
                Some(p),
                n,
                false,
                AF_INET.0 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        },
        |p, _| {
            let hdr = unsafe { &*(p as *const MIB_TCPTABLE_OWNER_PID) };
            let rows = unsafe {
                std::slice::from_raw_parts(hdr.table.as_ptr(), hdr.dwNumEntries as usize)
            };
            rows.iter()
                .map(|r| Conn {
                    pid: r.dwOwningPid,
                    proto: Proto::Tcp,
                    local: IpAddr::V4(from_v4(r.dwLocalAddr)),
                    local_port: port(r.dwLocalPort),
                    remote: Some(IpAddr::V4(from_v4(r.dwRemoteAddr))),
                    remote_port: port(r.dwRemotePort),
                    state: r.dwState,
                })
                .collect()
        },
        512,
    )
}

pub fn tcp_v6() -> Vec<Conn> {
    grow::<MIB_TCP6TABLE_OWNER_PID, Conn>(
        |p, n| unsafe {
            GetExtendedTcpTable(
                Some(p),
                n,
                false,
                AF_INET6.0 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        },
        |p, _| {
            let hdr = unsafe { &*(p as *const MIB_TCP6TABLE_OWNER_PID) };
            let rows = unsafe {
                std::slice::from_raw_parts(hdr.table.as_ptr(), hdr.dwNumEntries as usize)
            };
            rows.iter()
                .map(|r| Conn {
                    pid: r.dwOwningPid,
                    proto: Proto::Tcp,
                    local: IpAddr::V6(from_v6(&r.ucLocalAddr)),
                    local_port: port(r.dwLocalPort),
                    remote: Some(IpAddr::V6(from_v6(&r.ucRemoteAddr))),
                    remote_port: port(r.dwRemotePort),
                    state: r.dwState,
                })
                .collect()
        },
        512,
    )
}

pub fn udp_v4() -> Vec<Conn> {
    grow::<MIB_UDPTABLE_OWNER_PID, Conn>(
        |p, n| unsafe {
            GetExtendedUdpTable(Some(p), n, false, AF_INET.0 as u32, UDP_TABLE_OWNER_PID, 0)
        },
        |p, _| {
            let hdr = unsafe { &*(p as *const MIB_UDPTABLE_OWNER_PID) };
            let rows = unsafe {
                std::slice::from_raw_parts(hdr.table.as_ptr(), hdr.dwNumEntries as usize)
            };
            rows.iter()
                .map(|r| Conn {
                    pid: r.dwOwningPid,
                    proto: Proto::Udp,
                    local: IpAddr::V4(from_v4(r.dwLocalAddr)),
                    local_port: port(r.dwLocalPort),
                    remote: None,
                    remote_port: 0,
                    state: 0,
                })
                .collect()
        },
        256,
    )
}

pub fn udp_v6() -> Vec<Conn> {
    grow::<MIB_UDP6TABLE_OWNER_PID, Conn>(
        |p, n| unsafe {
            GetExtendedUdpTable(Some(p), n, false, AF_INET6.0 as u32, UDP_TABLE_OWNER_PID, 0)
        },
        |p, _| {
            let hdr = unsafe { &*(p as *const MIB_UDP6TABLE_OWNER_PID) };
            let rows = unsafe {
                std::slice::from_raw_parts(hdr.table.as_ptr(), hdr.dwNumEntries as usize)
            };
            rows.iter()
                .map(|r| Conn {
                    pid: r.dwOwningPid,
                    proto: Proto::Udp,
                    local: IpAddr::V6(from_v6(&r.ucLocalAddr)),
                    local_port: port(r.dwLocalPort),
                    remote: None,
                    remote_port: 0,
                    state: 0,
                })
                .collect()
        },
        256,
    )
}

pub fn all() -> Vec<Conn> {
    let mut v = Vec::new();
    v.extend(tcp_v4());
    v.extend(tcp_v6());
    v.extend(udp_v4());
    v.extend(udp_v6());
    v
}
